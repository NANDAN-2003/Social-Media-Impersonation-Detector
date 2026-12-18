"""Flask entrypoint for the Social Media Impersonation Detector."""

from __future__ import annotations

import base64
import logging
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import List, Optional

from flask import (
    Flask,
    Response,
    abort,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_wtf.csrf import CSRFProtect

from config import AppConfig
from image_compare import compare_faces, is_face_recognition_available
from services.auth import AuthError, AuthStore, User
from services.jobs import ScanJobManager, ScanRequest
from services.reporting import build_html_report, build_json_report
from services.results_manager import VALID_REVIEW_STATUSES
from services.scoring import DetectionConfig
from services.search import (
    filter_facebook_profiles,
    filter_instagram_profiles,
    search_social_links,
)
from services.security import SecurityValidationError, validate_uploaded_image
from services.settings_store import SettingsStore, UserSettings

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

_VALID_MODES = {"name_only", "image_only", "combined", "username_only", "advanced"}
_VALID_PLATFORMS = {"instagram", "facebook", "twitter", "linkedin"}


def _encode_image_for_preview(path: Optional[Path]) -> tuple[Optional[str], str]:
    if not path or not path.exists():
        return None, "image/jpeg"
    ext = path.suffix.lower().lstrip(".")
    mime = f"image/{'jpeg' if ext == 'jpg' else ext}"
    with open(path, "rb") as f:
        return base64.b64encode(f.read()).decode("utf-8"), mime


def _parse_float_field(raw: str | None, default: float, low: float, high: float) -> float:
    try:
        val = float((raw or "").strip())
        return max(low, min(high, val))
    except ValueError:
        return default


def _parse_detection_config(
    form, files, default_settings: UserSettings
) -> DetectionConfig:
    raw_mode = (form.get("detection_mode") or "").strip().lower()
    if not raw_mode:
        has_img = bool(
            (files.get("image") and files.get("image").filename)
            or (form.get("reference_image_url") or "").strip()
        )
        mode = "combined" if has_img else "name_only"
    else:
        mode = raw_mode if raw_mode in _VALID_MODES else default_settings.default_mode

    strategy = (form.get("match_strategy") or default_settings.default_strategy).strip().lower()
    if strategy not in {"fuzzy", "exact"}:
        strategy = "fuzzy"

    platforms_raw = form.getlist("platforms")
    platforms = [p.lower() for p in platforms_raw if p.lower() in _VALID_PLATFORMS]
    if not platforms:
        platforms = list(default_settings.default_platforms)

    if mode == "advanced":
        use_name = form.get("adv_use_name") == "on"
        use_username = form.get("adv_use_username") == "on"
        use_image = form.get("adv_use_image") == "on"
        if not (use_name or use_username or use_image):
            use_name = True
            use_image = True
    elif mode == "name_only":
        use_name, use_username, use_image = True, True, False
    elif mode == "username_only":
        use_name, use_username, use_image = False, True, False
    elif mode == "image_only":
        use_name, use_username, use_image = False, False, True
    else:
        use_name, use_username, use_image = True, True, True

    if "enable_facial_present" in form:
        enable_facial = form.get("enable_facial") == "on"
    elif "enable_facial" in form:
        enable_facial = form.get("enable_facial") != "off"
    else:
        enable_facial = default_settings.enable_facial_similarity

    return DetectionConfig(
        mode=mode,
        strategy=strategy,
        name_threshold=_parse_float_field(
            form.get("name_threshold"), default_settings.name_threshold, 10.0, 100.0
        ),
        username_threshold=_parse_float_field(
            form.get("username_threshold"), default_settings.username_threshold, 10.0, 100.0
        ),
        image_threshold=_parse_float_field(
            form.get("image_threshold"), default_settings.image_threshold, 10.0, 100.0
        ),
        face_tolerance=_parse_float_field(
            form.get("face_tolerance"), default_settings.face_tolerance, 0.2, 1.0
        ),
        enable_facial_similarity=enable_facial,
        weight_name=_parse_float_field(form.get("weight_name"), 25.0, 0.0, 100.0),
        weight_username=_parse_float_field(form.get("weight_username"), 25.0, 0.0, 100.0),
        weight_image=_parse_float_field(form.get("weight_image"), 35.0, 0.0, 100.0),
        weight_facial=_parse_float_field(form.get("weight_facial"), 15.0, 0.0, 100.0),
        platforms=platforms,
        use_name=use_name,
        use_username=use_username,
        use_image=use_image,
    )


def create_app(config: Optional[AppConfig] = None) -> Flask:
    """Application factory configured with security controls, settings store, and job manager."""
    cfg = config or AppConfig.from_env()
    cfg.upload_folder.mkdir(parents=True, exist_ok=True)
    cfg.scraped_folder.mkdir(parents=True, exist_ok=True)

    flask_app = Flask(__name__)
    flask_app.config["SECRET_KEY"] = cfg.secret_key
    flask_app.config["MAX_CONTENT_LENGTH"] = cfg.max_content_length
    flask_app.config["WTF_CSRF_ENABLED"] = cfg.wtf_csrf_enabled
    flask_app.config["SESSION_COOKIE_HTTPONLY"] = True
    flask_app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    flask_app.config["SESSION_COOKIE_SECURE"] = bool(cfg.is_vercel)
    flask_app.config["APP_CONFIG"] = cfg

    CSRFProtect(flask_app)
    job_manager = ScanJobManager(cfg)
    auth_store = AuthStore(db_path=cfg.db_path, database_url=cfg.database_url)
    settings_store = SettingsStore(
        cfg.base_dir / "instance" / "settings.json",
        database_url=cfg.database_url,
        owner_key="default",
    )
    flask_app.config["JOB_MANAGER"] = job_manager
    flask_app.config["AUTH_STORE"] = auth_store
    flask_app.config["SETTINGS_STORE"] = settings_store
    rate_lock = threading.Lock()
    rate_buckets: dict[str, deque[float]] = defaultdict(deque)

    def _safe_next_url(raw_next: str | None) -> str:
        val = (raw_next or "").strip()
        if val.startswith("/") and not val.startswith("//"):
            return val
        return url_for("index")

    def _current_user() -> Optional[User]:
        if hasattr(g, "_current_user"):
            return g._current_user
        uid = session.get("user_id")
        user = auth_store.get_user(uid) if uid else None
        g._current_user = user
        return user

    def _owner_scope() -> Optional[str]:
        if not cfg.require_auth:
            return None
        user = _current_user()
        return user.user_id if user else "__unauthenticated__"

    def _active_settings_store() -> SettingsStore:
        if not cfg.require_auth:
            return settings_store
        user = _current_user()
        if not user:
            return settings_store
        return SettingsStore(
            cfg.base_dir / "instance" / f"settings_{user.user_id}.json",
            database_url=cfg.database_url,
            owner_key=user.user_id,
        )

    @flask_app.before_request
    def enforce_authentication():
        if not cfg.require_auth:
            return None
        if request.endpoint in {"login", "register", "health", "static", None}:
            return None
        if _current_user() is None:
            session.pop("user_id", None)
            if request.path.startswith("/api/") or request.path.startswith("/export/"):
                return jsonify({"error": "Authentication required."}), 401
            return redirect(url_for("login", next=request.path))
        return None

    def _allow_rate_limited(bucket_name: str, limit: int, window_seconds: float = 60.0) -> bool:
        if limit <= 0:
            return True
        client_ip = (request.remote_addr or "local").strip()
        bucket_key = f"{bucket_name}:{client_ip}"
        now = time.monotonic()
        with rate_lock:
            dq = rate_buckets[bucket_key]
            while dq and now - dq[0] > window_seconds:
                dq.popleft()
            if len(dq) >= limit:
                return False
            dq.append(now)
            return True

    @flask_app.context_processor
    def inject_shell_context():
        user = _current_user()
        owner_id = _owner_scope()
        store = _active_settings_store()
        user_settings = store.load()
        if cfg.require_auth and user is None:
            nav_metrics = {
                "total_investigations": 0,
                "profiles_analyzed": 0,
                "potential_candidates": 0,
                "confirmed_cases": 0,
                "active_scans": 0,
            }
            latest = None
        else:
            nav_metrics = job_manager.get_dashboard_metrics(owner_id=owner_id)
            latest = job_manager.get_latest_job(owner_id=owner_id)
        return {
            "app_settings": user_settings,
            "capabilities": _capabilities(cfg),
            "nav_metrics": nav_metrics,
            "latest_job_id": latest["job_id"] if latest else None,
            "max_upload_mb": max(1, cfg.max_content_length // (1024 * 1024)),
            "current_user": user,
            "require_auth": cfg.require_auth,
        }

    def _render_investigate(
        error: Optional[str] = None,
        status_code: int = 200,
        selected_mode: Optional[str] = None,
    ):
        user_settings = _active_settings_store().load()
        mode = selected_mode or user_settings.default_mode
        if mode not in _VALID_MODES:
            mode = "combined"
        return (
            render_template(
                "investigate.html",
                error=error,
                selected_mode=mode,
                active_nav="investigate",
            ),
            status_code,
        )

    def _handle_scan_submission():
        user_settings = _active_settings_store().load()
        det_cfg = _parse_detection_config(request.form, request.files, user_settings)
        if not _allow_rate_limited("scan", cfg.scan_rate_limit_per_minute):
            return _render_investigate(
                error="Too many scans submitted in a short time. Please wait a minute and try again.",
                status_code=429,
                selected_mode=det_cfg.mode,
            )
        name = (request.form.get("name") or "").strip()
        username = (request.form.get("username") or "").strip()
        bio = (request.form.get("bio") or "").strip()
        manual_urls = (request.form.get("manual_urls") or "").strip()
        ref_image_url = (request.form.get("reference_image_url") or "").strip()

        if det_cfg.mode == "name_only" and not name:
            return _render_investigate(
                error="Name-Only mode requires entering a person's name.",
                status_code=400,
                selected_mode=det_cfg.mode,
            )
        if det_cfg.mode == "username_only" and not username:
            return _render_investigate(
                error="Username-Only mode requires entering a username/handle.",
                status_code=400,
                selected_mode=det_cfg.mode,
            )

        try:
            ref_path, _ = validate_uploaded_image(
                request.files.get("image"),
                cfg.upload_folder,
                cfg.allowed_extensions,
                cfg.max_content_length,
                max_pixels=cfg.max_image_pixels,
            )

            candidate_images: List[tuple[Path, str]] = []
            for file_key in ("candidate_images", "candidate_image"):
                for file_obj in request.files.getlist(file_key):
                    if file_obj and file_obj.filename:
                        saved_cand, _ = validate_uploaded_image(
                            file_obj,
                            cfg.upload_folder,
                            cfg.allowed_extensions,
                            cfg.max_content_length,
                            max_pixels=cfg.max_image_pixels,
                        )
                        if saved_cand:
                            candidate_images.append((saved_cand, Path(file_obj.filename).name))
        except SecurityValidationError as exc:
            return _render_investigate(
                error=str(exc),
                status_code=400,
                selected_mode=det_cfg.mode,
            )

        if det_cfg.mode == "image_only" and ref_path is None and not ref_image_url:
            return _render_investigate(
                error="Image-Only mode requires uploading a reference image (or providing a public Image URL).",
                status_code=400,
                selected_mode=det_cfg.mode,
            )

        if det_cfg.mode == "combined" and (not name or (ref_path is None and not ref_image_url)):
            return _render_investigate(
                error="Name + Image mode requires both a Name and a Reference Image.",
                status_code=400,
                selected_mode=det_cfg.mode,
            )

        if (
            det_cfg.mode == "advanced"
            and not name
            and not username
            and ref_path is None
            and not ref_image_url
        ):
            return _render_investigate(
                error="Advanced mode requires at least a name, username, or reference image.",
                status_code=400,
                selected_mode=det_cfg.mode,
            )

        preview_b64, preview_mime = _encode_image_for_preview(ref_path)
        owner_id = _owner_scope() or ""
        scan_req = ScanRequest(
            name=name,
            username=username,
            bio=bio,
            manual_urls_text=manual_urls,
            reference_image_path=ref_path,
            reference_image_url=ref_image_url,
            uploaded_image_b64=preview_b64,
            uploaded_image_mime=preview_mime,
            candidate_image_paths=candidate_images,
            detection_config=det_cfg,
            owner_id=owner_id,
        )

        if request.form.get("mode") == "sync":
            job_data = job_manager.run_scan_sync(scan_req)
            return render_template("results.html", active_nav="results", **job_data)

        if cfg.is_vercel:
            job_data = job_manager.run_scan_sync(scan_req)
            return redirect(url_for("scan_view", job_id=job_data["job_id"]))

        job_id = job_manager.submit_scan(scan_req)
        return redirect(url_for("scan_view", job_id=job_id))

    @flask_app.errorhandler(413)
    def file_too_large(_err):
        return _render_investigate(
            error="Uploaded file exceeds the maximum allowed size.",
            status_code=413,
        )

    @flask_app.route("/health", methods=["GET"])
    def health():
        return jsonify(
            {
                "status": "ok",
                "face_recognition_available": is_face_recognition_available(),
                "serpapi_configured": bool(cfg.serpapi_key),
            }
        )

    @flask_app.route("/login", methods=["GET", "POST"])
    def login():
        next_url = _safe_next_url(request.values.get("next"))
        if _current_user() is not None:
            return redirect(next_url)
        error = None
        submitted_username = ""
        status_code = 200
        if request.method == "POST":
            submitted_username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            if not _allow_rate_limited("auth", cfg.auth_rate_limit_per_minute):
                error = "Too many authentication attempts. Please wait a minute and try again."
                status_code = 429
            else:
                user = auth_store.authenticate(submitted_username, password)
                if user is None:
                    error = "Invalid username or password."
                    status_code = 401
                else:
                    session.clear()
                    session["user_id"] = user.user_id
                    return redirect(next_url)
        return (
            render_template(
                "auth.html",
                mode="login",
                error=error,
                next_url=next_url,
                submitted_username=submitted_username,
            ),
            status_code,
        )

    @flask_app.route("/register", methods=["GET", "POST"])
    def register():
        next_url = _safe_next_url(request.values.get("next"))
        if _current_user() is not None:
            return redirect(next_url)
        error = None
        submitted_username = ""
        status_code = 200
        if request.method == "POST":
            submitted_username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            confirm = request.form.get("confirm_password") or ""
            if not _allow_rate_limited("auth", cfg.auth_rate_limit_per_minute):
                error = "Too many authentication attempts. Please wait a minute and try again."
                status_code = 429
            elif password != confirm:
                error = "Passwords do not match."
                status_code = 400
            else:
                try:
                    user = auth_store.register(submitted_username, password)
                    session.clear()
                    session["user_id"] = user.user_id
                    return redirect(next_url)
                except AuthError as exc:
                    error = str(exc)
                    status_code = 400
        return (
            render_template(
                "auth.html",
                mode="register",
                error=error,
                next_url=next_url,
                submitted_username=submitted_username,
            ),
            status_code,
        )

    @flask_app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @flask_app.route("/", methods=["GET", "POST"])
    def index():
        if request.method == "POST":
            return _handle_scan_submission()
        owner_id = _owner_scope()
        jobs = job_manager.list_jobs(owner_id=owner_id)
        metrics = job_manager.get_dashboard_metrics(owner_id=owner_id)
        return render_template(
            "dashboard.html",
            active_nav="dashboard",
            metrics=metrics,
            recent_jobs=jobs,
        )

    @flask_app.route("/investigate", methods=["GET", "POST"])
    def investigate():
        if request.method == "POST":
            return _handle_scan_submission()
        req_mode = (request.args.get("mode") or "").strip().lower()
        return _render_investigate(selected_mode=req_mode if req_mode in _VALID_MODES else None)

    @flask_app.route("/history", methods=["GET"])
    def history():
        jobs = job_manager.list_jobs(owner_id=_owner_scope())
        return render_template("history.html", active_nav="history", jobs=jobs)

    @flask_app.route("/results", methods=["GET"])
    def latest_results():
        owner_id = _owner_scope()
        job_id = (request.args.get("job_id") or "").strip()
        job_data = (
            job_manager.get_job(job_id, owner_id=owner_id)
            if job_id
            else job_manager.get_latest_job(owner_id=owner_id)
        )
        if not job_data:
            return render_template("results.html", active_nav="results", no_jobs=True)
        if job_data["status"] in {"queued", "searching", "analyzing"}:
            return redirect(url_for("scan_view", job_id=job_data["job_id"]))
        return render_template("results.html", active_nav="results", no_jobs=False, **job_data)

    @flask_app.route("/reports", methods=["GET"])
    def reports():
        jobs = [
            j
            for j in job_manager.list_jobs(owner_id=_owner_scope())
            if j.get("status") == "completed"
        ]
        return render_template("reports.html", active_nav="reports", jobs=jobs)

    @flask_app.route("/settings", methods=["GET", "POST"])
    def settings():
        saved = False
        store = _active_settings_store()
        if request.method == "POST":
            current = store.load().to_dict()
            platforms = [
                p.lower()
                for p in request.form.getlist("default_platforms")
                if p.lower() in _VALID_PLATFORMS
            ]
            updated = store.save(
                {
                    "theme": request.form.get("theme", current["theme"]),
                    "default_mode": request.form.get("default_mode", current["default_mode"]),
                    "default_strategy": request.form.get(
                        "default_strategy", current["default_strategy"]
                    ),
                    "default_platforms": platforms or current["default_platforms"],
                    "name_threshold": request.form.get(
                        "name_threshold", current["name_threshold"]
                    ),
                    "username_threshold": request.form.get(
                        "username_threshold", current["username_threshold"]
                    ),
                    "image_threshold": request.form.get(
                        "image_threshold", current["image_threshold"]
                    ),
                    "face_tolerance": request.form.get(
                        "face_tolerance", current["face_tolerance"]
                    ),
                    "enable_facial_similarity": request.form.get("enable_facial_similarity") == "on",
                    "auto_cleanup_uploads": request.form.get("auto_cleanup_uploads") == "on",
                    "upload_retention_seconds": request.form.get(
                        "upload_retention_seconds", current["upload_retention_seconds"]
                    ),
                }
            )
            saved = True
        else:
            updated = store.load()
        return render_template(
            "settings.html",
            active_nav="settings",
            settings_obj=updated,
            saved=saved,
            app_config=cfg,
        )

    @flask_app.route("/about", methods=["GET"])
    def about():
        return render_template("about.html", active_nav="about")

    @flask_app.route("/scan/<job_id>", methods=["GET"])
    def scan_view(job_id: str):
        job_data = job_manager.get_job(job_id, owner_id=_owner_scope())
        if not job_data:
            abort(404)
        if job_data["status"] in {"completed", "failed"}:
            return render_template("results.html", active_nav="results", no_jobs=False, **job_data)
        return render_template("scan_status.html", active_nav="results", job=job_data)

    @flask_app.route("/api/scan/<job_id>", methods=["GET"])
    def scan_status_api(job_id: str):
        job_data = job_manager.get_job(job_id, owner_id=_owner_scope())
        if not job_data:
            return jsonify({"error": "Job not found"}), 404
        return jsonify(
            {
                "job_id": job_data["job_id"],
                "status": job_data["status"],
                "message": job_data["message"],
                "processed": job_data["processed"],
                "total": job_data["total"],
                "redirect_url": url_for("scan_view", job_id=job_id),
            }
        )

    @flask_app.route("/api/scan/<job_id>/review", methods=["POST"])
    def update_review_status(job_id: str):
        payload = request.get_json(silent=True) or {}
        candidate_id = (payload.get("candidate_id") or "").strip()
        raw_status = payload.get("review_status")
        review_status = raw_status.strip().lower() if isinstance(raw_status, str) else None
        analyst_notes = payload.get("analyst_notes")
        if analyst_notes is not None:
            analyst_notes = str(analyst_notes)

        if not candidate_id or (
            review_status is None and analyst_notes is None
        ) or (review_status is not None and review_status not in VALID_REVIEW_STATUSES):
            return jsonify({"error": "Invalid candidate_id, review_status, or analyst_notes"}), 400

        updated = job_manager.set_review_status(
            job_id,
            candidate_id,
            review_status=review_status,
            analyst_notes=analyst_notes,
            owner_id=_owner_scope(),
        )
        if not updated:
            return jsonify({"error": "Scan job or candidate not found"}), 404
        return jsonify(updated)

    @flask_app.route("/api/scan/<job_id>/delete", methods=["POST"])
    def delete_scan_job(job_id: str):
        deleted = job_manager.delete_job(job_id, owner_id=_owner_scope())
        if not deleted:
            return jsonify({"error": "Investigation not found"}), 404
        return jsonify({"deleted": True, "job_id": job_id})

    @flask_app.route("/api/theme", methods=["POST"])
    def save_theme_api():
        payload = request.get_json(silent=True) or {}
        theme = str(payload.get("theme", "dark")).lower()
        if theme not in {"dark", "light"}:
            return jsonify({"error": "Invalid theme"}), 400
        store = _active_settings_store()
        current = store.load().to_dict()
        current["theme"] = theme
        updated = store.save(current)
        return jsonify({"theme": updated.theme})

    @flask_app.route("/export/<job_id>.json", methods=["GET"])
    def export_json(job_id: str):
        job_data = job_manager.get_job(job_id, owner_id=_owner_scope())
        if not job_data:
            abort(404)
        payload = build_json_report(job_data)
        return Response(
            payload,
            mimetype="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="impersonation_report_{job_id}.json"'
            },
        )

    @flask_app.route("/export/<job_id>.html", methods=["GET"])
    def export_html(job_id: str):
        job_data = job_manager.get_job(job_id, owner_id=_owner_scope())
        if not job_data:
            abort(404)
        payload = build_html_report(job_data)
        return Response(
            payload,
            mimetype="text/html",
            headers={
                "Content-Disposition": f'attachment; filename="impersonation_report_{job_id}.html"'
            },
        )

    return flask_app


def _capabilities(cfg: AppConfig) -> dict:
    return {
        "serpapi": bool(cfg.serpapi_key),
        "face_recognition": is_face_recognition_available(),
        "x_official_api": bool(cfg.x_bearer_token),
        "instagram_scraper": bool(cfg.instagram_username and cfg.instagram_password),
        "facebook_scraper": bool(cfg.facebook_username and cfg.facebook_password),
        "twitter_scraper": bool(cfg.twitter_username and cfg.twitter_password),
    }


app = create_app()

__all__ = [
    "app",
    "compare_faces",
    "create_app",
    "filter_facebook_profiles",
    "filter_instagram_profiles",
    "search_social_links",
]

if __name__ == "__main__":
    cfg = app.config["APP_CONFIG"]
    app.run(host="127.0.0.1", port=5000, debug=cfg.debug)
