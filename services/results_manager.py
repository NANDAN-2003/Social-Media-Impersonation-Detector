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

from services.db import DatabaseBackend

logger = logging.getLogger(__name__)
VALID_REVIEW_STATUSES = {"unreviewed", "legitimate", "suspected", "ignored"}


def json_safe(value: Any) -> Any:
    """Recursively convert NumPy/scalar objects into pure JSON-serializable Python primitives."""
    if isinstance(value, dict):
        return {str(k): json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    if hasattr(value, "item") and not isinstance(value, (bytes, bytearray)):
        try:
            value = value.item()
        except Exception:
            pass
    if isinstance(value, bool):
        return bool(value)
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        return float(value)
    return value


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
            "results": json_safe(list(self.results)),
            "created_at": float(self.created_at),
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


def _deserialize_job(raw_json: str) -> Optional[JobState]:
    try:
        data = json.loads(raw_json)
        valid_fields = set(JobState.__dataclass_fields__.keys())
        filtered = {k: v for k, v in data.items() if k in valid_fields}
        return JobState(**filtered)
    except (ValueError, TypeError):
        return None


class ResultsManager:
    """Thread-safe store for scan jobs with SQLite and PostgreSQL (Neon) persistence."""

    def __init__(
        self,
        max_jobs: int = 100,
        db_path: Optional[Path] = None,
        database_url: str = "",
    ) -> None:
        self._lock = threading.Lock()
        self._jobs: Dict[str, JobState] = {}
        self._max_jobs = max_jobs
        self._db = (
            DatabaseBackend(db_path=db_path, database_url=database_url)
            if (db_path is not None or (database_url or "").strip())
            else None
        )
        self._schema_ready = False
        if self._db is not None and not self._db.is_postgres:
            self._ensure_schema()
            self._load_from_db()

    def _ensure_schema(self) -> None:
        if self._db is None or self._schema_ready:
            return
        with self._db.connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sentinelid_scan_jobs (
                    job_id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL DEFAULT '',
                    created_at DOUBLE PRECISION NOT NULL,
                    state_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_sentinelid_scan_jobs_owner_created ON sentinelid_scan_jobs (owner_id, created_at DESC)"
            )
            if not self._db.is_postgres:
                legacy = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='scan_jobs'"
                ).fetchone()
                if legacy:
                    try:
                        conn.execute(
                            "INSERT OR IGNORE INTO sentinelid_scan_jobs (job_id, owner_id, created_at, state_json) "
                            "SELECT job_id, COALESCE(owner_id, ''), created_at, state_json FROM scan_jobs"
                        )
                    except Exception:
                        pass
        self._schema_ready = True

    def _load_from_db(self) -> None:
        if self._db is None or self._db.is_postgres:
            return
        try:
            with self._db.connect() as conn:
                rows = conn.execute(
                    "SELECT state_json FROM sentinelid_scan_jobs ORDER BY created_at DESC LIMIT ?",
                    (self._max_jobs,),
                ).fetchall()
            for (raw_json,) in rows:
                state = _deserialize_job(raw_json)
                if state is None:
                    continue
                if state.status in {"queued", "searching", "analyzing"}:
                    state.status = "failed"
                    state.message = "Scan interrupted by server restart."
                self._jobs[state.job_id] = state
        except (sqlite3.Error, Exception) as exc:
            logger.warning("Could not load persisted jobs from SQLite: %s", exc)

    def _persist_job(self, state: JobState) -> None:
        if self._db is None:
            return
        try:
            self._ensure_schema()
            payload = json.dumps(json_safe(asdict(state)))
            with self._db.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO sentinelid_scan_jobs (job_id, owner_id, created_at, state_json)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(job_id) DO UPDATE SET
                        owner_id = excluded.owner_id,
                        state_json = excluded.state_json
                    """
                    if not self._db.is_postgres
                    else """
                    INSERT INTO sentinelid_scan_jobs (job_id, owner_id, created_at, state_json)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT (job_id) DO UPDATE SET
                        owner_id = EXCLUDED.owner_id,
                        state_json = EXCLUDED.state_json
                    """,
                    (state.job_id, state.owner_id, state.created_at, payload),
                )
        except Exception as exc:
            logger.warning("Failed to persist job %s: %s", state.job_id, exc)

    def _delete_from_db(self, job_id: str) -> None:
        if self._db is None:
            return
        try:
            self._ensure_schema()
            with self._db.connect() as conn:
                conn.execute("DELETE FROM sentinelid_scan_jobs WHERE job_id = ?", (job_id,))
        except Exception as exc:
            logger.warning("Failed to delete job %s: %s", job_id, exc)

    def _fetch_job_db(self, job_id: str) -> Optional[JobState]:
        if self._db is None:
            return None
        self._ensure_schema()
        with self._db.connect() as conn:
            row = conn.execute(
                "SELECT state_json FROM sentinelid_scan_jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
        return _deserialize_job(row[0]) if row else None

    def _fetch_jobs_db(self, owner_id: Optional[str]) -> List[JobState]:
        if self._db is None:
            return []
        self._ensure_schema()
        with self._db.connect() as conn:
            if owner_id is None:
                rows = conn.execute(
                    "SELECT state_json FROM sentinelid_scan_jobs ORDER BY created_at DESC LIMIT ?",
                    (self._max_jobs,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT state_json FROM sentinelid_scan_jobs WHERE owner_id = ? ORDER BY created_at DESC LIMIT ?",
                    (owner_id, self._max_jobs),
                ).fetchall()
        states: List[JobState] = []
        for (raw_json,) in rows:
            st = _deserialize_job(raw_json)
            if st is not None:
                states.append(st)
        return states

    def register(self, state: JobState) -> None:
        with self._lock:
            self._prune_old_jobs()
            self._jobs[state.job_id] = state
            self._persist_job(state)

    def get_job(self, job_id: str, owner_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        with self._lock:
            if self._db is not None and self._db.is_postgres:
                job = self._fetch_job_db(job_id)
            else:
                job = self._jobs.get(job_id)
            if not job:
                return None
            if owner_id is not None and job.owner_id != owner_id:
                return None
            return job.to_dict()

    def list_jobs(self, owner_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Return stored investigations sorted newest-first, optionally scoped to owner_id."""
        with self._lock:
            if self._db is not None and self._db.is_postgres:
                ordered = self._fetch_jobs_db(owner_id)
            else:
                items = [
                    j for j in self._jobs.values() if owner_id is None or j.owner_id == owner_id
                ]
                ordered = sorted(items, key=lambda j: j.created_at, reverse=True)
            return [j.to_dict() for j in ordered]

    def get_latest_job(self, owner_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Return the most recent investigation, or None."""
        jobs = self.list_jobs(owner_id=owner_id)
        return jobs[0] if jobs else None

    def get_dashboard_metrics(self, owner_id: Optional[str] = None) -> Dict[str, int]:
        """Compute aggregate real metrics across stored investigations."""
        with self._lock:
            if self._db is not None and self._db.is_postgres:
                jobs = self._fetch_jobs_db(owner_id)
            else:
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
            if self._db is not None and self._db.is_postgres:
                job = self._fetch_job_db(job_id)
            else:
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
            if not job and self._db is not None and self._db.is_postgres:
                job = self._fetch_job_db(job_id)
            if not job:
                return
            for k, v in kwargs.items():
                setattr(job, k, v)
            self._jobs[job_id] = job
            self._persist_job(job)

    def append_warning(self, job_id: str, warning: str) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job and self._db is not None and self._db.is_postgres:
                job = self._fetch_job_db(job_id)
            if job and warning not in job.warnings:
                job.warnings.append(warning)
                self._jobs[job_id] = job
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
            if self._db is not None and self._db.is_postgres:
                job = self._fetch_job_db(job_id)
            else:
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
                    self._jobs[job_id] = job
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
