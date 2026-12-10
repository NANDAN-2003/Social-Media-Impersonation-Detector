"""ResultsManager for scan history, summary statistics, analyst notes, and manual review actions."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

VALID_REVIEW_STATUSES = {"unreviewed", "legitimate", "suspected", "ignored"}


@dataclass
class JobState:
    """Thread-safe state container for an investigation scan job."""

    job_id: str
    name: str
    username: str
    bio: str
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
    results: List[Dict[str, Any]] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    detected_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    )

    def to_dict(self) -> Dict[str, Any]:
        summary = compute_summary(self.results)
        return {
            "job_id": self.job_id,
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
    """Thread-safe store for scan jobs, candidate results, and manual review statuses."""

    def __init__(self, max_jobs: int = 100) -> None:
        self._lock = threading.Lock()
        self._jobs: Dict[str, JobState] = {}
        self._max_jobs = max_jobs

    def register(self, state: JobState) -> None:
        with self._lock:
            self._prune_old_jobs()
            self._jobs[state.job_id] = state

    def get_job(self, job_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            job = self._jobs.get(job_id)
            return job.to_dict() if job else None

    def list_jobs(self) -> List[Dict[str, Any]]:
        """Return all stored investigations sorted newest-first."""
        with self._lock:
            ordered = sorted(
                self._jobs.values(), key=lambda j: j.created_at, reverse=True
            )
            return [j.to_dict() for j in ordered]

    def get_latest_job(self) -> Optional[Dict[str, Any]]:
        """Return the most recent investigation, or None."""
        with self._lock:
            if not self._jobs:
                return None
            latest = max(self._jobs.values(), key=lambda j: j.created_at)
            return latest.to_dict()

    def get_dashboard_metrics(self) -> Dict[str, int]:
        """Compute aggregate real metrics across stored investigations."""
        with self._lock:
            jobs = list(self._jobs.values())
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

    def delete_job(self, job_id: str) -> bool:
        """Delete an investigation by job_id. Returns True if found and deleted."""
        with self._lock:
            return self._jobs.pop(job_id, None) is not None

    def update_job(self, job_id: str, **kwargs: Any) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return
            for k, v in kwargs.items():
                setattr(job, k, v)

    def append_warning(self, job_id: str, warning: str) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job and warning not in job.warnings:
                job.warnings.append(warning)

    def set_review_status(
        self,
        job_id: str,
        candidate_id: str,
        review_status: Optional[str] = None,
        analyst_notes: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        if review_status is not None and review_status not in VALID_REVIEW_STATUSES:
            raise ValueError(f"Invalid review status '{review_status}'.")
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return None
            for item in job.results:
                if item.get("candidate_id") == candidate_id:
                    if review_status is not None:
                        item["review_status"] = review_status
                    if analyst_notes is not None:
                        item["analyst_notes"] = analyst_notes[:1000]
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
