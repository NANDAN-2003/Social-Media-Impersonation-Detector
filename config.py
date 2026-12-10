"""Application configuration loaded securely from environment variables."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Set

from dotenv import dotenv_values, load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _env_str(name: str, default: str = "") -> str:
    val = (os.getenv(name) or "").strip()
    if val:
        return val
    env_file = BASE_DIR / ".env"
    if env_file.exists():
        file_val = (dotenv_values(env_file).get(name) or "").strip()
        if file_val:
            return file_val
    return default


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: str | None, default: int, minimum: int = 1) -> int:
    if value is None:
        return default
    try:
        parsed = int(value.strip())
        return max(minimum, parsed)
    except ValueError:
        return default


def _parse_float(value: str | None, default: float, minimum: float = 0.0) -> float:
    if value is None:
        return default
    try:
        parsed = float(value.strip())
        return max(minimum, parsed)
    except ValueError:
        return default


@dataclass
class AppConfig:
    """Central configuration for the Social Media Impersonation Detector."""

    base_dir: Path = BASE_DIR
    upload_folder: Path = BASE_DIR / "static" / "uploads"
    scraped_folder: Path = BASE_DIR / "static" / "scraped"

    secret_key: str = field(
        default_factory=lambda: os.getenv("FLASK_SECRET_KEY") or secrets.token_hex(32)
    )
    debug: bool = field(default_factory=lambda: _parse_bool(os.getenv("FLASK_DEBUG"), False))
    wtf_csrf_enabled: bool = field(
        default_factory=lambda: _parse_bool(os.getenv("WTF_CSRF_ENABLED"), True)
    )

    max_content_length: int = field(
        default_factory=lambda: _parse_int(os.getenv("MAX_UPLOAD_MB"), 5) * 1024 * 1024
    )
    max_image_download_bytes: int = field(
        default_factory=lambda: _parse_int(os.getenv("MAX_DOWNLOAD_MB"), 5) * 1024 * 1024
    )
    allowed_extensions: Set[str] = field(
        default_factory=lambda: {"png", "jpg", "jpeg", "webp"}
    )

    serpapi_key: str = field(default_factory=lambda: _env_str("SERPAPI_KEY"))

    # Optional Selenium credentials (disabled unless provided in environment)
    instagram_username: str = field(
        default_factory=lambda: _env_str("INSTAGRAM_USERNAME")
    )
    instagram_password: str = field(
        default_factory=lambda: _env_str("INSTAGRAM_PASSWORD")
    )
    facebook_username: str = field(
        default_factory=lambda: _env_str("FACEBOOK_USERNAME")
    )
    facebook_password: str = field(
        default_factory=lambda: _env_str("FACEBOOK_PASSWORD")
    )
    twitter_username: str = field(
        default_factory=lambda: _env_str("TWITTER_USERNAME")
    )
    twitter_password: str = field(
        default_factory=lambda: _env_str("TWITTER_PASSWORD")
    )

    # Optional official API tokens (user-supplied)
    x_bearer_token: str = field(
        default_factory=lambda: _env_str("X_BEARER_TOKEN")
    )
    meta_access_token: str = field(
        default_factory=lambda: _env_str("META_ACCESS_TOKEN")
    )

    enable_selenium_scraping: bool = field(
        default_factory=lambda: _parse_bool(os.getenv("ENABLE_SELENIUM_SCRAPING"), True)
    )
    request_timeout: int = field(
        default_factory=lambda: _parse_int(os.getenv("REQUEST_TIMEOUT"), 12)
    )
    selenium_timeout: int = field(
        default_factory=lambda: _parse_int(os.getenv("SELENIUM_TIMEOUT"), 15)
    )
    scan_max_results: int = field(
        default_factory=lambda: _parse_int(os.getenv("SCAN_MAX_RESULTS"), 12)
    )
    face_match_tolerance: float = field(
        default_factory=lambda: _parse_float(os.getenv("FACE_MATCH_TOLERANCE"), 0.6)
    )
    upload_retention_seconds: int = field(
        default_factory=lambda: _parse_int(os.getenv("UPLOAD_RETENTION_SECONDS"), 1800)
    )

    @classmethod
    def from_env(cls) -> "AppConfig":
        """Reload environment variables and build a fresh AppConfig instance."""
        load_dotenv(BASE_DIR / ".env", override=False)
        return cls()
