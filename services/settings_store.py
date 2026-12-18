"""Persistent non-secret user preferences for appearance, defaults, and privacy."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List

from services.db import DatabaseBackend

logger = logging.getLogger(__name__)

_VALID_THEMES = {"dark", "light"}
_VALID_MODES = {"combined", "name_only", "image_only", "username_only", "advanced"}
_VALID_STRATEGIES = {"fuzzy", "exact"}
_VALID_PLATFORMS = {"instagram", "facebook", "twitter", "linkedin"}


@dataclass
class UserSettings:
    """User-configurable investigation and appearance preferences."""

    theme: str = "dark"
    default_mode: str = "combined"
    default_strategy: str = "fuzzy"
    default_platforms: List[str] = field(
        default_factory=lambda: ["instagram", "facebook", "twitter", "linkedin"]
    )
    name_threshold: float = 65.0
    username_threshold: float = 70.0
    image_threshold: float = 70.0
    face_tolerance: float = 0.6
    enable_facial_similarity: bool = True
    auto_cleanup_uploads: bool = True
    upload_retention_seconds: int = 1800

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class SettingsStore:
    """JSON file or PostgreSQL store for non-secret application settings."""

    def __init__(
        self,
        settings_path: Path,
        database_url: str = "",
        owner_key: str = "default",
    ) -> None:
        self.settings_path = settings_path
        self.owner_key = owner_key or "default"
        self._lock = threading.Lock()
        self._db = (
            DatabaseBackend(database_url=database_url)
            if (database_url or "").strip()
            else None
        )
        self._schema_ready = False

    def _ensure_schema(self) -> None:
        if self._db is None or self._schema_ready:
            return
        with self._db.connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sentinelid_user_settings (
                    owner_key TEXT PRIMARY KEY,
                    settings_json TEXT NOT NULL,
                    updated_at DOUBLE PRECISION NOT NULL
                )
                """
            )
        self._schema_ready = True

    def load(self) -> UserSettings:
        with self._lock:
            if self._db is not None and self._db.is_postgres:
                try:
                    self._ensure_schema()
                    with self._db.connect() as conn:
                        row = conn.execute(
                            "SELECT settings_json FROM sentinelid_user_settings WHERE owner_key = ?",
                            (self.owner_key,),
                        ).fetchone()
                    if not row:
                        return UserSettings()
                    raw = json.loads(row[0])
                    return self._sanitize(raw) if isinstance(raw, dict) else UserSettings()
                except Exception as exc:
                    logger.warning("Failed to load DB settings (%s); using defaults.", exc)
                    return UserSettings()

            if not self.settings_path.exists():
                return UserSettings()
            try:
                raw = json.loads(self.settings_path.read_text(encoding="utf-8"))
                if not isinstance(raw, dict):
                    return UserSettings()
                return self._sanitize(raw)
            except (OSError, ValueError) as exc:
                logger.warning("Failed to load settings.json (%s); using defaults.", exc)
                return UserSettings()

    def save(self, data: Dict[str, Any]) -> UserSettings:
        clean = self._sanitize(data)
        with self._lock:
            if self._db is not None and self._db.is_postgres:
                self._ensure_schema()
                payload = json.dumps(clean.to_dict())
                with self._db.connect() as conn:
                    conn.execute(
                        """
                        INSERT INTO sentinelid_user_settings (owner_key, settings_json, updated_at)
                        VALUES (?, ?, ?)
                        ON CONFLICT (owner_key) DO UPDATE SET
                            settings_json = EXCLUDED.settings_json,
                            updated_at = EXCLUDED.updated_at
                        """,
                        (self.owner_key, payload, time.time()),
                    )
                return clean

            self.settings_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self.settings_path.with_suffix(".json.tmp")
            tmp_path.write_text(json.dumps(clean.to_dict(), indent=2), encoding="utf-8")
            os.replace(tmp_path, self.settings_path)
        return clean

    def _sanitize(self, raw: Dict[str, Any]) -> UserSettings:
        defaults = UserSettings()
        theme = str(raw.get("theme", defaults.theme)).lower()
        if theme not in _VALID_THEMES:
            theme = defaults.theme

        mode = str(raw.get("default_mode", defaults.default_mode)).lower()
        if mode not in _VALID_MODES:
            mode = defaults.default_mode

        strategy = str(raw.get("default_strategy", defaults.default_strategy)).lower()
        if strategy not in _VALID_STRATEGIES:
            strategy = defaults.default_strategy

        plats_raw = raw.get("default_platforms", defaults.default_platforms)
        if isinstance(plats_raw, list):
            plats = [str(p).lower() for p in plats_raw if str(p).lower() in _VALID_PLATFORMS]
        else:
            plats = defaults.default_platforms
        if not plats:
            plats = defaults.default_platforms

        def _clamp(key: str, default: float, low: float, high: float) -> float:
            try:
                return max(low, min(high, float(raw.get(key, default))))
            except (TypeError, ValueError):
                return default

        try:
            retention = max(60, min(86400, int(raw.get("upload_retention_seconds", defaults.upload_retention_seconds))))
        except (TypeError, ValueError):
            retention = defaults.upload_retention_seconds

        return UserSettings(
            theme=theme,
            default_mode=mode,
            default_strategy=strategy,
            default_platforms=plats,
            name_threshold=_clamp("name_threshold", defaults.name_threshold, 10.0, 100.0),
            username_threshold=_clamp("username_threshold", defaults.username_threshold, 10.0, 100.0),
            image_threshold=_clamp("image_threshold", defaults.image_threshold, 10.0, 100.0),
            face_tolerance=_clamp("face_tolerance", defaults.face_tolerance, 0.2, 1.0),
            enable_facial_similarity=bool(raw.get("enable_facial_similarity", defaults.enable_facial_similarity)),
            auto_cleanup_uploads=bool(raw.get("auto_cleanup_uploads", defaults.auto_cleanup_uploads)),
            upload_retention_seconds=retention,
        )
