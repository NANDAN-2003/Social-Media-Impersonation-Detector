"""ResultsManager for scan history, summary statistics, analyst notes, and manual review actions."""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)
VALID_REVIEW_STATUSES = {"unreviewed", "legitimate", "suspected", "ignored"}


@dataclass
class JobState:
    """Thread-safe state container for an investigation scan job."""

    job_id: str
    name: str
    username: str
    bio: str
    owner_id: str = ""
    mode: str = "combined"
    strategy: str = "fuzzy"
    platforms: List[str] = field(default_factory=list)
    sources_queried: List[str] = field(default_factory=list)
    status: str = "queued"  # queued | searching | analyzing | completed | failed
    message: str = "Queued for analysis..."
    total: int = 0
    processed: int = 0
    warnings: List[str] = field(default_factory=list)
    error: str = ""
    uploaded_image_b64: Optional[str] = None
    uploaded_image_mime: str = "image/jpeg"
    detection_config: Dict[str, Any] = field(default_factory=dict)
    results: List[Dict[str, Any]] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    detected_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    )

    def to_dict(self) -> Dict[str, Any]:
        summary = compute_summary(self.results)
        return {
            "job_id": self.job_id,
            "owner_id": self.owner_id,
            "name": self.name,
            "username": self.username,
            "bio": self.bio,
            "mode": self.mode,
            "strategy": self.strategy,
            "platforms": list(self.platforms),
            "sources_queried": list(self.sources_queried),
            "status": self.status,
            "message": self.message,
            "total": self.total,
            "processed": self.processed,
            "warnings": list(self.warnings),
            "error": self.error,
            "uploaded_image_b64": self.uploaded_image_b64,
            "uploaded_image_mime": self.uploaded_image_mime,
            "detection_config": dict(self.detection_config),
            "results": list(self.results),
            "created_at": self.created_at,
            "detected_at": self.detected_at,
            "summary": summary,
        }


def compute_summary(results: List[Dict[str, Any]]) -> Dict[str, int]:
    """Compute counts by candidate label and manual review status."""
    return {
        "total": len(results),
        "total_candidates": len(results),
        "strong": sum(1 for r in results if r.get("candidate_label") == "Strong candidate"),
        "possible": sum(1 for r in results if r.get("candidate_label") == "Possible candidate"),
        "weak": sum(1 for r in results if r.get("candidate_label") == "Weak candidate"),
        "no_match": sum(1 for r in results if r.get("candidate_label") == "No significant match"),
        "suspected": sum(1 for r in results if r.get("review_status") == "suspected"),
        "legitimate": sum(1 for r in results if r.get("review_status") == "legitimate"),
        "ignored": sum(1 for r in results if r.get("review_status") == "ignored"),
    }


class ResultsManager:
    """Thread-safe store for scan jobs with optional SQLite persistence."""

    def __init__(self, max_jobs: int = 100, db_path: Optional[Path] = None) -> None:
        self._lock = threading.Lock()
        self._jobs: Dict[str, JobState] = {}
        self._max_jobs = max_jobs
        self._db_path = Path(db_path) if db_path else None
        if self._db_path is not None:
            self._init_db()
            self._load_from_db()

    def _connect(self) -> sqlite3.Connection:
        assert self._db_path is not None
        conn = sqlite3.connect(str(self._db_path), timeout=10)
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_db(self) -> None:
        assert self._db_path is not None
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_jobs (
                    job_id TEXT PRIMARY KEY,
                    created_at REAL NOT NULL,
                    state_json TEXT NOT NULL
                )
                """
            )

    def _load_from_db(self) -> None:
        assert self._db_path is not None
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT state_json FROM scan_jobs ORDER BY created_at DESC LIMIT ?",
                    (self._max_jobs,),
                ).fetchall()
            valid_fields = set(JobState.__dataclass_fields__.keys())
            for (raw_json,) in rows:
                data = json.loads(raw_json)
                filtered = {k: v for k, v in data.items() if k in valid_fields}
                state = JobState(**filtered)
                # Interrupted scans from a prior server process should not stay stuck active
                if state.status in {"queued", "searching", "analyzing"}:
                    state.status = "failed"
                    state.message = "Scan interrupted by server restart."
                self._jobs[state.job_id] = state
        except (sqlite3.Error, ValueError, TypeError) as exc:
            logger.warning("Could not load persisted jobs from SQLite: %s", exc)

    def _persist_job(self, state: JobState) -> None:
        if self._db_path is None:
            return
        try:
            payload = json.dumps(asdict(state))
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO scan_jobs (job_id, created_at, state_json)
                    VALUES (?, ?, ?)
                    ON CONFLICT(job_id) DO UPDATE SET state_json = excluded.state_json
                    """,
                    (state.job_id, state.created_at, payload),
                )
        except sqlite3.Error as exc:
            logger.warning("Failed to persist job %s to SQLite: %s", state.job_id, exc)

    def _delete_from_db(self, job_id: str) -> None:
        if self._db_path is None:
            return
        try:
            with self._connect() as conn:
                conn.execute("DELETE FROM scan_jobs WHERE job_id = ?", (job_id,))
        except sqlite3.Error as exc:
            logger.warning("Failed to delete job %s from SQLite: %s", job_id, exc)

    def register(self, state: JobState) -> None:
        with self._lock:
            self._prune_old_jobs()
            self._jobs[state.job_id] = state
            self._persist_job(state)

    def get_job(self, job_id: str, owner_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return None
            if owner_id is not None and job.owner_id != owner_id:
                return None
            return job.to_dict()

    def list_jobs(self, owner_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Return stored investigations sorted newest-first, optionally scoped to owner_id."""
        with self._lock:
            items = [
                j for j in self._jobs.values() if owner_id is None or j.owner_id == owner_id
            ]
            ordered = sorted(items, key=lambda j: j.created_at, reverse=True)
            return [j.to_dict() for j in ordered]

    def get_latest_job(self, owner_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Return the most recent investigation, or None."""
        with self._lock:
            items = [
                j for j in self._jobs.values() if owner_id is None or j.owner_id == owner_id
            ]
            if not items:
                return None
            latest = max(items, key=lambda j: j.created_at)
            return latest.to_dict()

    def get_dashboard_metrics(self, owner_id: Optional[str] = None) -> Dict[str, int]:
        """Compute aggregate real metrics across stored investigations."""
        with self._lock:
            jobs = [
                j for j in self._jobs.values() if owner_id is None or j.owner_id == owner_id
            ]
            profiles_analyzed = sum(len(j.results) for j in jobs)
            potential_candidates = sum(
                1
                for j in jobs
                for r in j.results
                if r.get("candidate_label") in {"Strong candidate", "Possible candidate"}
            )
            confirmed_cases = sum(
                1
                for j in jobs
                for r in j.results
                if r.get("review_status") == "suspected"
            )
            active_scans = sum(
                1 for j in jobs if j.status in {"queued", "searching", "analyzing"}
            )
            return {
                "total_investigations": len(jobs),
                "profiles_analyzed": profiles_analyzed,
                "potential_candidates": potential_candidates,
                "confirmed_cases": confirmed_cases,
                "active_scans": active_scans,
            }

    def delete_job(self, job_id: str, owner_id: Optional[str] = None) -> bool:
        """Delete an investigation by job_id. Returns True if found and permitted."""
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return False
            if owner_id is not None and job.owner_id != owner_id:
                return False
            self._jobs.pop(job_id, None)
            self._delete_from_db(job_id)
            return True

    def update_job(self, job_id: str, **kwargs: Any) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return
            for k, v in kwargs.items():
                setattr(job, k, v)
            self._persist_job(job)

    def append_warning(self, job_id: str, warning: str) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job and warning not in job.warnings:
                job.warnings.append(warning)
                self._persist_job(job)

    def set_review_status(
        self,
        job_id: str,
        candidate_id: str,
        review_status: Optional[str] = None,
        analyst_notes: Optional[str] = None,
        owner_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        if review_status is not None and review_status not in VALID_REVIEW_STATUSES:
            raise ValueError(f"Invalid review status '{review_status}'.")
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return None
            if owner_id is not None and job.owner_id != owner_id:
                return None
            for item in job.results:
                if item.get("candidate_id") == candidate_id:
                    if review_status is not None:
                        item["review_status"] = review_status
                    if analyst_notes is not None:
                        item["analyst_notes"] = analyst_notes[:1000]
                    self._persist_job(job)
                    return {
                        "candidate_id": candidate_id,
                        "review_status": item.get("review_status", "unreviewed"),
                        "analyst_notes": item.get("analyst_notes", ""),
                        "summary": compute_summary(job.results),
                    }
        return None

    def _prune_old_jobs(self) -> None:
        if len(self._jobs) < self._max_jobs:
            return
        oldest = sorted(self._jobs.items(), key=lambda kv: kv[1].created_at)
        for key, _ in oldest[: len(self._jobs) - self._max_jobs + 1]:
            self._jobs.pop(key, None)
            self._delete_from_db(key)
