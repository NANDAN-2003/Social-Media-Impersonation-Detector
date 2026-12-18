"""Application configuration loaded securely from environment variables."""

from __future__ import annotations

import os
import secrets
import tempfile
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
    is_vercel: bool = field(default_factory=lambda: bool(os.getenv("VERCEL")))
    database_url: str = field(
        default_factory=lambda: _env_str("DATABASE_URL") or _env_str("POSTGRES_URL")
    )
    upload_folder: Path = BASE_DIR / "instance" / "uploads"
    scraped_folder: Path = BASE_DIR / "instance" / "scraped"

    def __post_init__(self) -> None:
        if self.is_vercel:
            tmp_root = Path(tempfile.gettempdir())
            default_up = self.base_dir / "instance" / "uploads"
            default_sc = self.base_dir / "instance" / "scraped"
            if self.upload_folder == default_up:
                self.upload_folder = tmp_root / "sentinel_uploads"
            if self.scraped_folder == default_sc:
                self.scraped_folder = tmp_root / "sentinel_scraped"

    @property
    def db_path(self) -> Path:
        if self.is_vercel and self.base_dir == BASE_DIR:
            return Path(tempfile.gettempdir()) / "sentinel.db"
        return self.base_dir / "instance" / "sentinel.db"

    secret_key: str = field(
        default_factory=lambda: _env_str("FLASK_SECRET_KEY") or secrets.token_hex(32)
    )
    debug: bool = field(default_factory=lambda: _parse_bool(os.getenv("FLASK_DEBUG"), False))
    wtf_csrf_enabled: bool = field(
        default_factory=lambda: _parse_bool(os.getenv("WTF_CSRF_ENABLED"), True)
    )
    require_auth: bool = field(
        default_factory=lambda: _parse_bool(os.getenv("REQUIRE_AUTH"), True)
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
    enable_public_metadata_fetch: bool = field(
        default_factory=lambda: _parse_bool(os.getenv("ENABLE_PUBLIC_METADATA_FETCH"), True)
    )
    request_timeout: int = field(
        default_factory=lambda: _parse_int(os.getenv("REQUEST_TIMEOUT"), 12)
    )
    selenium_timeout: int = field(
        default_factory=lambda: _parse_int(os.getenv("SELENIUM_TIMEOUT"), 15)
    )
    scan_max_results: int = field(
        default_factory=lambda: _parse_int(os.getenv("SCAN_MAX_RESULTS"), 24)
    )
    scan_workers: int = field(
        default_factory=lambda: _parse_int(os.getenv("SCAN_WORKERS"), 4)
    )
    scan_rate_limit_per_minute: int = field(
        default_factory=lambda: _parse_int(os.getenv("SCAN_RATE_LIMIT_PER_MINUTE"), 20, minimum=0)
    )
    auth_rate_limit_per_minute: int = field(
        default_factory=lambda: _parse_int(os.getenv("AUTH_RATE_LIMIT_PER_MINUTE"), 10, minimum=0)
    )
    max_image_pixels: int = field(
        default_factory=lambda: _parse_int(os.getenv("MAX_IMAGE_PIXELS"), 25_000_000, minimum=100_000)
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
