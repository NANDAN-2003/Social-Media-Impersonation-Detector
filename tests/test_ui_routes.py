"""Tests for SOC UI pages, settings persistence, history deletion, and analyst notes."""

from pathlib import Path

from app import create_app
from config import AppConfig


def _cfg(tmp_path: Path) -> AppConfig:
    return AppConfig(
        base_dir=tmp_path,
        upload_folder=tmp_path / "uploads",
        scraped_folder=tmp_path / "scraped",
        secret_key="test-secret",
        wtf_csrf_enabled=False,
        require_auth=False,
        serpapi_key="",
        enable_selenium_scraping=False,
        enable_public_metadata_fetch=False,
    )


def test_all_ui_pages_render_and_empty_states(tmp_path: Path):
    app = create_app(_cfg(tmp_path))
    client = app.test_client()

    for route in ("/", "/investigate", "/history", "/results", "/reports", "/settings", "/about"):
        res = client.get(route)
        assert res.status_code == 200, f"Route {route} failed with {res.status_code}"

    # Verify mode preselection via query param
    img_page = client.get("/investigate?mode=image_only")
    assert img_page.status_code == 200
    assert b'value="image_only"' in img_page.data


def test_settings_persistence_and_theme_api(tmp_path: Path):
    cfg = _cfg(tmp_path)
    app = create_app(cfg)
    client = app.test_client()

    save_res = client.post(
        "/settings",
        data={
            "theme": "light",
            "default_mode": "name_only",
            "default_strategy": "exact",
            "default_platforms": ["instagram", "twitter"],
            "name_threshold": "80",
            "username_threshold": "75",
            "image_threshold": "85",
            "face_tolerance": "0.5",
            "upload_retention_seconds": "900",
        },
    )
    assert save_res.status_code == 200
    assert b"Settings saved" in save_res.data

    # Reload via fresh app instance pointing at same base_dir
    app2 = create_app(cfg)
    loaded = app2.config["SETTINGS_STORE"].load()
    assert loaded.theme == "light"
    assert loaded.default_mode == "name_only"
    assert loaded.default_strategy == "exact"
    assert loaded.default_platforms == ["instagram", "twitter"]
    assert loaded.name_threshold == 80.0

    # Theme API endpoint
    theme_res = client.post("/api/theme", json={"theme": "dark"})
    assert theme_res.status_code == 200
    assert theme_res.get_json()["theme"] == "dark"


def test_history_analyst_notes_reports_and_delete(tmp_path: Path):
    app = create_app(_cfg(tmp_path))
    client = app.test_client()

    scan_res = client.post(
        "/investigate",
        data={
            "detection_mode": "name_only",
            "name": "Jane Doe",
            "username": "janedoe",
            "manual_urls": "https://www.instagram.com/janedoe_official/",
            "mode": "sync",
        },
    )
    assert scan_res.status_code == 200

    manager = app.config["JOB_MANAGER"]
    job_id = manager.get_latest_job()["job_id"]
    cand_id = manager.get_job(job_id)["results"][0]["candidate_id"]

    # Save analyst notes + review status
    note_res = client.post(
        f"/api/scan/{job_id}/review",
        json={
            "candidate_id": cand_id,
            "review_status": "suspected",
            "analyst_notes": "Verified impersonation pattern against official bio.",
        },
    )
    assert note_res.status_code == 200
    assert note_res.get_json()["analyst_notes"].startswith("Verified impersonation")

    # Dashboard, History, Reports, and latest Results should now show real data
    assert b"Jane Doe" in client.get("/").data
    assert b"Jane Doe" in client.get("/history").data
    assert b"Jane Doe" in client.get("/reports").data
    assert b"Jane Doe" in client.get("/results").data

    # Delete investigation
    del_res = client.post(f"/api/scan/{job_id}/delete")
    assert del_res.status_code == 200
    assert del_res.get_json()["deleted"] is True
    assert manager.get_job(job_id) is None


def test_sqlite_persistence_across_restart_and_rate_limit(tmp_path: Path):
    from io import BytesIO
    from PIL import Image

    buf = BytesIO()
    Image.new("RGB", (64, 64), color=(20, 100, 180)).save(buf, format="PNG")
    img_bytes = buf.getvalue()

    cfg = _cfg(tmp_path)
    cfg.scan_rate_limit_per_minute = 2
    app1 = create_app(cfg)
    c1 = app1.test_client()

    r1 = c1.post(
        "/investigate",
        data={
            "detection_mode": "combined",
            "name": "Jane Doe",
            "username": "janedoe",
            "image": (BytesIO(img_bytes), "ref.png"),
            "candidate_image": (BytesIO(img_bytes), "cand.png"),
            "manual_urls": "https://www.instagram.com/janedoe_official/",
            "mode": "sync",
        },
        content_type="multipart/form-data",
    )
    assert r1.status_code == 200
    job_id = app1.config["JOB_MANAGER"].get_latest_job()["job_id"]

    # Exported HTML report includes embedded visual preview
    html_rep = c1.get(f"/export/{job_id}.html")
    assert html_rep.status_code == 200
    assert b"data:image/" in html_rep.data

    # Fresh app instance reloads persisted job from SQLite
    app2 = create_app(cfg)
    reloaded = app2.config["JOB_MANAGER"].get_job(job_id)
    assert reloaded is not None
    assert reloaded["name"] == "Jane Doe"
    assert reloaded["results"][0]["image_match_score"] == 100.0

    # Rate limit blocks 3rd scan within 60s
    r2 = c1.post("/investigate", data={"detection_mode": "name_only", "name": "Jane Doe", "mode": "sync"})
    assert r2.status_code == 200
    r3 = c1.post("/investigate", data={"detection_mode": "name_only", "name": "Jane Doe", "mode": "sync"})
    assert r3.status_code == 429
