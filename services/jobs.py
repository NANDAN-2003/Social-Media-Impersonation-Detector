"""Background scan job manager orchestrating mode-aware discovery, retrieval, and scoring."""

from __future__ import annotations

import base64
import logging
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from config import AppConfig
from image_compare import ImageComparisonResult, compare_profile_images
from scraper.api_providers import fetch_meta_profile_official, fetch_x_profile_official
from scraper.base import ScrapedProfile, ScraperStatus
from scraper.facebook_scraper import FacebookScraper
from scraper.instagram_scraper import InstagramScraper
from scraper.twitter_scraper import TwitterScraper
from services.reporting import get_reporting_guidance
from services.results_manager import JobState, ResultsManager
from services.scoring import (
    CandidateAccountData,
    DetectionConfig,
    DetectionScoringService,
    LegitimateAccountInput,
)
from services.search import (
    PlatformSearchService,
    SearchCandidate,
    SearchError,
    parse_manual_profile_urls,
    search_social_candidates,
)
from services.security import (
    SecurityValidationError,
    cleanup_expired_files,
    safe_download_image,
    sanitize_identifier,
)

logger = logging.getLogger(__name__)

_LABEL_ORDER = {
    "Strong candidate": 0,
    "Possible candidate": 1,
    "Weak candidate": 2,
    "No significant match": 3,
}


class ScanRequest:
    """Parameters for an impersonation risk scan job across all detection modes."""

    def __init__(
        self,
        name: str = "",
        username: str = "",
        bio: str = "",
        manual_urls_text: str = "",
        reference_image_path: Optional[Path] = None,
        reference_image_url: str = "",
        uploaded_image_b64: Optional[str] = None,
        uploaded_image_mime: str = "image/jpeg",
        candidate_image_path: Optional[Path] = None,
        candidate_image_paths: Optional[List[tuple[Path, str]]] = None,
        detection_config: Optional[DetectionConfig] = None,
    ) -> None:
        self.name = name
        self.username = username
        self.bio = bio
        self.manual_urls_text = manual_urls_text
        self.reference_image_path = reference_image_path
        self.reference_image_url = (reference_image_url or "").strip()
        self.uploaded_image_b64 = uploaded_image_b64
        self.uploaded_image_mime = uploaded_image_mime
        self.candidate_image_path = candidate_image_path
        self.candidate_image_paths = list(candidate_image_paths or [])
        if candidate_image_path and not self.candidate_image_paths:
            self.candidate_image_paths = [(candidate_image_path, candidate_image_path.name)]
        self.detection_config = detection_config or DetectionConfig()


def _file_to_b64(path: Optional[str | Path]) -> Optional[str]:
    if not path:
        return None
    p = Path(path)
    if not p.exists():
        return None
    with open(p, "rb") as f:
        return base64.b64encode(f.read()).decode("utf-8")


def _safe_unlink(path: Optional[str | Path]) -> None:
    if not path:
        return
    try:
        p = Path(path)
        if p.exists() and p.is_file():
            p.unlink()
    except OSError as exc:
        logger.debug("Could not delete temporary file %s: %s", path, exc)


class ScanJobManager:
    """Manages asynchronous impersonation scan jobs and delegates result storage to ResultsManager."""

    def __init__(
        self,
        config: AppConfig,
        max_workers: int = 2,
        max_jobs: int = 100,
        search_fn: Optional[Callable[..., List[SearchCandidate]]] = None,
    ) -> None:
        self.config = config
        self._executor = ThreadPoolExecutor(max_workers=max_workers)
        self.results_manager = ResultsManager(max_jobs=max_jobs)
        self._custom_search_fn = search_fn

    def _build_job_state(self, job_id: str, req: ScanRequest) -> JobState:
        cfg = req.detection_config
        return JobState(
            job_id=job_id,
            name=req.name or req.username or "(Image-Only Scan)",
            username=req.username,
            bio=req.bio,
            mode=cfg.mode,
            strategy=cfg.strategy,
            platforms=list(cfg.platforms),
            uploaded_image_b64=req.uploaded_image_b64,
            uploaded_image_mime=req.uploaded_image_mime,
        )

    def submit_scan(self, req: ScanRequest) -> str:
        """Register a new scan job and execute it asynchronously."""
        job_id = uuid.uuid4().hex[:12]
        state = self._build_job_state(job_id, req)
        self.results_manager.register(state)
        self._executor.submit(self._run_job, job_id, req)
        return job_id

    def run_scan_sync(self, req: ScanRequest) -> Dict[str, Any]:
        """Run a scan synchronously (used for unit tests or sync mode)."""
        job_id = uuid.uuid4().hex[:12]
        state = self._build_job_state(job_id, req)
        self.results_manager.register(state)
        self._run_job(job_id, req)
        return self.get_job(job_id) or state.to_dict()

    def get_job(self, job_id: str) -> Optional[Dict[str, Any]]:
        return self.results_manager.get_job(job_id)

    def list_jobs(self) -> List[Dict[str, Any]]:
        return self.results_manager.list_jobs()

    def get_latest_job(self) -> Optional[Dict[str, Any]]:
        return self.results_manager.get_latest_job()

    def get_dashboard_metrics(self) -> Dict[str, int]:
        return self.results_manager.get_dashboard_metrics()

    def delete_job(self, job_id: str) -> bool:
        return self.results_manager.delete_job(job_id)

    def set_review_status(
        self,
        job_id: str,
        candidate_id: str,
        review_status: Optional[str] = None,
        analyst_notes: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        return self.results_manager.set_review_status(
            job_id, candidate_id, review_status=review_status, analyst_notes=analyst_notes
        )

    def _resolve_serpapi_key(self) -> str:
        if self.config.serpapi_key:
            return self.config.serpapi_key
        env_file = self.config.base_dir / ".env"
        if env_file.exists():
            from dotenv import dotenv_values

            val = (dotenv_values(env_file).get("SERPAPI_KEY") or "").strip()
            if val:
                self.config.serpapi_key = val
                return val
        return ""

    def _discover_candidates(
        self, job_id: str, req: ScanRequest
    ) -> tuple[List[SearchCandidate], List[str]]:
        cfg = req.detection_config
        manual = parse_manual_profile_urls(
            req.manual_urls_text, max_results=self.config.scan_max_results
        )
        sources_queried: List[str] = []
        if manual:
            sources_queried.append("Manual Profile URLs")

        discovered: List[SearchCandidate] = []
        serpapi_key = self._resolve_serpapi_key()
        search_service = PlatformSearchService(
            api_key=serpapi_key,
            timeout=self.config.request_timeout,
        )

        # Text / Name / Username web discovery
        wants_text_search = cfg.mode in {"name_only", "combined", "username_only"} or (
            cfg.mode == "advanced" and (cfg.use_name or cfg.use_username)
        )
        if wants_text_search and (req.name.strip() or req.username.strip()):
            if self._custom_search_fn is not None:
                sources_queried.append("Custom Search Provider")
                try:
                    discovered.extend(
                        self._custom_search_fn(
                            name=req.name,
                            username=req.username,
                            api_key=serpapi_key,
                            max_results=self.config.scan_max_results,
                            timeout=self.config.request_timeout,
                        )
                    )
                except SearchError as exc:
                    self.results_manager.append_warning(job_id, f"Web discovery warning: {exc}")
            elif serpapi_key:
                try:
                    exec_res = search_service.search_text_profiles(
                        name=req.name,
                        username=req.username,
                        platforms=cfg.platforms,
                        max_results=self.config.scan_max_results,
                        username_only=(cfg.mode == "username_only"),
                    )
                    discovered.extend(exec_res.candidates)
                    sources_queried.extend(exec_res.sources_queried)
                    for w in exec_res.warnings:
                        self.results_manager.append_warning(job_id, w)
                except SearchError as exc:
                    self.results_manager.append_warning(job_id, f"Web discovery warning: {exc}")
            elif not manual:
                self.results_manager.append_warning(
                    job_id,
                    "SERPAPI_KEY is not configured. Provide SERPAPI_KEY in .env for automatic discovery, "
                    "or paste specific profile URLs manually.",
                )

        # Image-only or Combined reverse image search when public reference_image_url is supplied
        wants_image_search = cfg.mode in {"image_only", "combined", "advanced"} and cfg.use_image
        if wants_image_search and req.reference_image_url:
            rev_res = search_service.search_reverse_image_url(
                req.reference_image_url,
                platforms=cfg.platforms,
                max_results=self.config.scan_max_results,
            )
            discovered.extend(rev_res.candidates)
            sources_queried.extend(rev_res.sources_queried)
            for w in rev_res.warnings:
                self.results_manager.append_warning(job_id, w)
        elif cfg.mode == "image_only" and not req.reference_image_url and not manual and not req.candidate_image_paths:
            self.results_manager.append_warning(
                job_id,
                "Local-only image files cannot be reverse-searched by Google without a public Image URL. "
                "Provide a Public Image URL, Manual Suspect Profile URLs, or upload Suspect Screenshots to compare.",
            )

        merged: List[SearchCandidate] = []
        seen = set()
        for cand in manual + discovered:
            key = cand.url.lower()
            if key not in seen:
                seen.add(key)
                merged.append(cand)
            if len(merged) >= self.config.scan_max_results:
                break

        return merged, list(dict.fromkeys(sources_queried))

    def _fetch_platform_profiles(
        self, job_id: str, candidates: List[SearchCandidate], req: ScanRequest
    ) -> Dict[str, ScrapedProfile]:
        """Retrieve profiles per platform when image/profile scraping is needed and configured."""
        profiles: Dict[str, ScrapedProfile] = {}
        cfg = req.detection_config
        needs_avatar = cfg.mode in {"image_only", "combined", "advanced"} and cfg.use_image
        if not needs_avatar:
            for cand in candidates:
                profiles[cand.url] = ScrapedProfile(
                    url=cand.url,
                    platform=cand.platform,
                    handle=cand.handle,
                    status=ScraperStatus.OK,
                )
            return profiles

        by_platform: Dict[str, List[SearchCandidate]] = {}
        for cand in candidates:
            by_platform.setdefault(cand.platform, []).append(cand)

        self.config.scraped_folder.mkdir(parents=True, exist_ok=True)

        # 1. X / Twitter
        for cand in by_platform.get("twitter", []):
            safe_handle = sanitize_identifier(cand.handle or "x")
            save_path = self.config.scraped_folder / f"{job_id}_{safe_handle}_x.jpg"
            if self.config.x_bearer_token:
                profiles[cand.url] = fetch_x_profile_official(
                    handle=cand.handle,
                    profile_url=cand.url,
                    save_path=save_path,
                    bearer_token=self.config.x_bearer_token,
                    timeout=self.config.request_timeout,
                    max_download_bytes=self.config.max_image_download_bytes,
                )

        remaining_x = [c for c in by_platform.get("twitter", []) if c.url not in profiles]
        if remaining_x:
            if (
                self.config.enable_selenium_scraping
                and self.config.twitter_username
                and self.config.twitter_password
            ):
                with TwitterScraper(
                    username=self.config.twitter_username,
                    password=self.config.twitter_password,
                    timeout=self.config.selenium_timeout,
                    max_download_bytes=self.config.max_image_download_bytes,
                ) as scraper:
                    for cand in remaining_x:
                        safe_handle = sanitize_identifier(cand.handle or "x")
                        save_path = self.config.scraped_folder / f"{job_id}_{safe_handle}_x.jpg"
                        profiles[cand.url] = scraper.fetch_profile(
                            cand.url, save_path, handle=cand.handle
                        )
            else:
                for cand in remaining_x:
                    profiles[cand.url] = ScrapedProfile(
                        url=cand.url,
                        platform="twitter",
                        handle=cand.handle,
                        status=ScraperStatus.UNCONFIGURED,
                        error_message="X API token and scraper credentials not configured.",
                    )

        # 2. Instagram
        ig_cands = by_platform.get("instagram", [])
        if ig_cands:
            if (
                self.config.enable_selenium_scraping
                and self.config.instagram_username
                and self.config.instagram_password
            ):
                with InstagramScraper(
                    username=self.config.instagram_username,
                    password=self.config.instagram_password,
                    timeout=self.config.selenium_timeout,
                    max_download_bytes=self.config.max_image_download_bytes,
                ) as scraper:
                    for cand in ig_cands:
                        safe_handle = sanitize_identifier(cand.handle or "ig")
                        save_path = self.config.scraped_folder / f"{job_id}_{safe_handle}_ig.jpg"
                        profiles[cand.url] = scraper.fetch_profile(
                            cand.url, save_path, handle=cand.handle
                        )
            else:
                for cand in ig_cands:
                    if self.config.meta_access_token:
                        profiles[cand.url] = fetch_meta_profile_official(
                            cand.handle,
                            cand.url,
                            "instagram",
                            self.config.scraped_folder / f"{job_id}.jpg",
                            self.config.meta_access_token,
                        )
                    else:
                        profiles[cand.url] = ScrapedProfile(
                            url=cand.url,
                            platform="instagram",
                            handle=cand.handle,
                            status=ScraperStatus.UNCONFIGURED,
                            error_message="Instagram scraper credentials not configured.",
                        )

        # 3. Facebook
        fb_cands = by_platform.get("facebook", [])
        if fb_cands:
            if (
                self.config.enable_selenium_scraping
                and self.config.facebook_username
                and self.config.facebook_password
            ):
                with FacebookScraper(
                    username=self.config.facebook_username,
                    password=self.config.facebook_password,
                    timeout=self.config.selenium_timeout,
                    max_download_bytes=self.config.max_image_download_bytes,
                ) as scraper:
                    for cand in fb_cands:
                        safe_handle = sanitize_identifier(cand.handle or "fb")
                        save_path = self.config.scraped_folder / f"{job_id}_{safe_handle}_fb.jpg"
                        profiles[cand.url] = scraper.fetch_profile(
                            cand.url, save_path, handle=cand.handle
                        )
            else:
                for cand in fb_cands:
                    profiles[cand.url] = ScrapedProfile(
                        url=cand.url,
                        platform="facebook",
                        handle=cand.handle,
                        status=ScraperStatus.UNCONFIGURED,
                        error_message="Facebook scraper credentials not configured.",
                    )

        # 4. LinkedIn (metadata-only via discovery; no automated login scraping)
        for cand in by_platform.get("linkedin", []):
            profiles[cand.url] = ScrapedProfile(
                url=cand.url,
                platform="linkedin",
                handle=cand.handle,
                status=ScraperStatus.UNSUPPORTED,
                error_message="LinkedIn live scraping disabled; assessed via discovery metadata.",
            )

        # Fallback: if a reverse-image result brought a thumbnail_url and live scraping failed/unconfigured
        for cand in candidates:
            prof = profiles.get(cand.url)
            if prof and not prof.image_path and cand.thumbnail_url:
                thumb_path = (
                    self.config.scraped_folder
                    / f"{job_id}_{sanitize_identifier(cand.handle or 'thumb')}_thumb.jpg"
                )
                try:
                    safe_download_image(
                        cand.thumbnail_url,
                        thumb_path,
                        timeout=self.config.request_timeout,
                        max_bytes=self.config.max_image_download_bytes,
                    )
                    prof.image_path = str(thumb_path)
                    prof.status = ScraperStatus.OK
                    prof.error_message = ""
                except SecurityValidationError:
                    pass

        return profiles

    def _run_job(self, job_id: str, req: ScanRequest) -> None:
        downloaded_ref_path: Optional[Path] = None
        try:
            cfg = req.detection_config
            self.results_manager.update_job(
                job_id, status="searching", message="Searching permitted profile sources..."
            )

            # Download public reference image URL if user didn't upload a local file
            ref_img_path = req.reference_image_path
            if not ref_img_path and req.reference_image_url:
                self.config.upload_folder.mkdir(parents=True, exist_ok=True)
                downloaded_ref_path = self.config.upload_folder / f"{job_id}_ref_url.jpg"
                try:
                    safe_download_image(
                        req.reference_image_url,
                        downloaded_ref_path,
                        timeout=self.config.request_timeout,
                        max_bytes=self.config.max_image_download_bytes,
                    )
                    ref_img_path = downloaded_ref_path
                    b64 = _file_to_b64(downloaded_ref_path)
                    if b64:
                        self.results_manager.update_job(
                            job_id, uploaded_image_b64=b64, uploaded_image_mime="image/jpeg"
                        )
                except SecurityValidationError as exc:
                    self.results_manager.append_warning(
                        job_id, f"Could not download public reference image URL: {exc}"
                    )
                    downloaded_ref_path = None

            candidates, sources_queried = self._discover_candidates(job_id, req)
            if req.candidate_image_paths:
                sources_queried.append("Direct Uploaded Suspect Images")
            sources_queried = list(dict.fromkeys(sources_queried))

            total_items = len(candidates) + (
                len(req.candidate_image_paths) if not any(c.source == "manual" for c in candidates) else 0
            )
            self.results_manager.update_job(
                job_id,
                status="analyzing",
                total=total_items,
                sources_queried=sources_queried,
                message=f"Analyzing {total_items} candidate item(s)...",
            )

            scraped_map = (
                self._fetch_platform_profiles(job_id, candidates, req) if candidates else {}
            )
            legit = LegitimateAccountInput(
                name=req.name,
                username=req.username,
                bio=req.bio,
                image_path=str(ref_img_path) if ref_img_path else None,
                image_url=req.reference_image_url,
            )
            scorer = DetectionScoringService(config=cfg)
            results: List[Dict[str, Any]] = []
            processed = 0

            # Evaluate discovered & manual URL candidates
            for idx, cand in enumerate(candidates):
                scraped = scraped_map.get(
                    cand.url,
                    ScrapedProfile(
                        url=cand.url,
                        platform=cand.platform,
                        handle=cand.handle,
                        status=ScraperStatus.UNSUPPORTED,
                    ),
                )

                cand_img_path = scraped.image_path
                cand_img_source = scraped.status.value
                if not cand_img_path and cand.source == "manual" and req.candidate_image_paths:
                    fallback_path, _ = req.candidate_image_paths[
                        min(idx, len(req.candidate_image_paths) - 1)
                    ]
                    cand_img_path = str(fallback_path)
                    cand_img_source = "manual_upload"

                img_result: Optional[ImageComparisonResult] = None
                if ref_img_path and cand_img_path and cfg.use_image and cfg.mode != "name_only" and cfg.mode != "username_only":
                    img_result = compare_profile_images(
                        ref_img_path,
                        cand_img_path,
                        tolerance=cfg.face_tolerance,
                        image_threshold=cfg.image_threshold,
                        enable_facial=cfg.enable_facial_similarity,
                        strategy=cfg.strategy,
                    )

                scraped_b64 = _file_to_b64(cand_img_path)
                if scraped.image_path:
                    _safe_unlink(scraped.image_path)

                cand_data = CandidateAccountData(
                    url=cand.url,
                    platform=cand.platform,
                    handle=scraped.handle or cand.handle,
                    display_name=scraped.display_name,
                    bio_text=scraped.bio,
                    search_title=cand.title,
                    search_snippet=cand.snippet,
                    source=cand.source,
                    scrape_status=cand_img_source,
                    scrape_error=scraped.error_message,
                    scraped_image_path=cand_img_path,
                    scraped_image_b64=scraped_b64,
                )
                assessment = scorer.assess(legit, cand_data, img_result)
                results.append(
                    self._serialize_result_item(
                        cand_id=f"cand_{idx + 1}",
                        cand_data=cand_data,
                        img_result=img_result,
                        assessment=assessment,
                    )
                )
                processed += 1
                self.results_manager.update_job(
                    job_id,
                    processed=processed,
                    message=f"Analyzed {processed} of {total_items} candidate(s)...",
                )

            # Evaluate directly uploaded suspect screenshots when no manual URL consumed them
            if req.candidate_image_paths and not any(c.source == "manual" for c in candidates):
                for s_idx, (cand_path, orig_name) in enumerate(req.candidate_image_paths):
                    img_result = None
                    if ref_img_path:
                        img_result = compare_profile_images(
                            ref_img_path,
                            cand_path,
                            tolerance=cfg.face_tolerance,
                            image_threshold=cfg.image_threshold,
                            enable_facial=cfg.enable_facial_similarity,
                            strategy=cfg.strategy,
                        )
                    cand_b64 = _file_to_b64(cand_path)
                    cand_data = CandidateAccountData(
                        url="",
                        platform="uploaded_image",
                        handle=orig_name,
                        display_name=orig_name,
                        source="manual_upload",
                        scrape_status="manual_upload",
                        scraped_image_path=str(cand_path),
                        scraped_image_b64=cand_b64,
                    )
                    assessment = scorer.assess(legit, cand_data, img_result)
                    results.append(
                        self._serialize_result_item(
                            cand_id=f"upload_{s_idx + 1}",
                            cand_data=cand_data,
                            img_result=img_result,
                            assessment=assessment,
                        )
                    )
                    processed += 1
                    self.results_manager.update_job(
                        job_id,
                        processed=processed,
                        message=f"Analyzed {processed} of {total_items} candidate(s)...",
                    )

            results.sort(
                key=lambda r: (
                    _LABEL_ORDER.get(r["candidate_label"], 9),
                    -(1 if r["both_name_and_image_matched"] else 0),
                    -(r["risk_score"] if r["risk_score"] is not None else -1.0),
                )
            )
            self.results_manager.update_job(
                job_id,
                status="completed",
                results=results,
                message="Scan complete.",
            )
        except Exception as exc:
            logger.exception("Unhandled error in scan job %s", job_id)
            self.results_manager.update_job(
                job_id,
                status="failed",
                error=f"Unexpected scan error: {exc}",
                message="Scan failed.",
            )
        finally:
            _safe_unlink(req.reference_image_path)
            _safe_unlink(downloaded_ref_path)
            for cand_path, _ in req.candidate_image_paths:
                _safe_unlink(cand_path)
            cleanup_expired_files(
                self.config.upload_folder, self.config.upload_retention_seconds
            )
            cleanup_expired_files(
                self.config.scraped_folder, self.config.upload_retention_seconds
            )

    def _serialize_result_item(
        self,
        cand_id: str,
        cand_data: CandidateAccountData,
        img_result: Optional[ImageComparisonResult],
        assessment,
    ) -> Dict[str, Any]:
        guidance = get_reporting_guidance(cand_data.platform)
        return {
            "candidate_id": cand_id,
            "url": cand_data.url,
            "platform": cand_data.platform,
            "handle": cand_data.handle,
            "display_name": cand_data.display_name or cand_data.search_title,
            "search_snippet": cand_data.search_snippet,
            "source": cand_data.source,
            "scrape_status": cand_data.scrape_status,
            "scrape_error": cand_data.scrape_error,
            "scraped_image_b64": cand_data.scraped_image_b64,
            "image_status": img_result.status if img_result else "NOT_COMPARED",
            "exact_match": img_result.exact_match if img_result else False,
            "image_match_type": assessment.image_match_type,
            "image_match_score": assessment.image_match_score,
            "crop_resilient_pct": img_result.crop_resilient_pct if img_result else None,
            "perceptual_similarity_pct": (
                img_result.perceptual_similarity_pct if img_result else None
            ),
            "facial_status": img_result.facial_status if img_result else "NOT_RUN",
            "facial_similarity_score": assessment.facial_similarity_score,
            "face_match": img_result.face_match if img_result else None,
            "face_distance": img_result.face_distance if img_result else None,
            "face_similarity_pct": img_result.face_similarity_pct if img_result else None,
            "risk_level": assessment.risk_level,
            "candidate_label": assessment.candidate_label,
            "detection_method": assessment.detection_method,
            "risk_score": assessment.risk_score,
            "confidence": assessment.confidence,
            "username_score": assessment.username_score,
            "username_indicator": assessment.username_indicator,
            "display_name_score": assessment.display_name_score,
            "name_match_type": assessment.name_match_type,
            "bio_score": assessment.bio_score,
            "visual_score": assessment.visual_score,
            "both_name_and_image_matched": assessment.both_name_and_image_matched,
            "reasons": assessment.reasons,
            "cautions": assessment.cautions,
            "is_exact_own_handle": assessment.is_exact_own_handle,
            "review_status": "unreviewed",
            "analyst_notes": "",
            "detected_at": cand_data.source,
            "reporting_url": guidance["url"],
            "reporting_label": guidance["label"],
            "reporting_instructions": guidance["instructions"],
        }
