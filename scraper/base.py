"""Shared scraper types, status codes, and reusable WebDriver session helpers."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Optional

from selenium import webdriver
from selenium.webdriver.chrome.options import Options

logger = logging.getLogger(__name__)


class ScraperStatus(str, Enum):
    """Explicit retrieval outcomes distinguishing unavailable data from mismatches."""

    OK = "ok"
    AUTH_REQUIRED = "auth_required"
    BLOCKED = "blocked"
    UNCONFIGURED = "unconfigured"
    UNSUPPORTED = "unsupported"
    NOT_FOUND = "not_found"
    ERROR = "error"


@dataclass
class ScrapedProfile:
    """Normalized profile metadata and local image path from a scraper or API provider."""

    url: str
    platform: str
    handle: str = ""
    display_name: str = ""
    bio: str = ""
    image_path: Optional[str] = None
    image_url: Optional[str] = None
    status: ScraperStatus = ScraperStatus.UNSUPPORTED
    error_message: str = ""


def create_headless_chrome(timeout: int = 15) -> webdriver.Chrome:
    """Create a headless Chrome WebDriver with explicit page-load timeouts."""
    options = Options()
    options.add_argument("--headless=new")
    options.add_argument("--disable-gpu")
    options.add_argument("--window-size=1280,900")
    driver = webdriver.Chrome(options=options)
    driver.set_page_load_timeout(timeout)
    return driver


class BasePlatformScraper:
    """Context-managed base class that reuses a single browser session across profiles."""

    platform: str = "generic"

    def __init__(
        self,
        username: str = "",
        password: str = "",
        timeout: int = 15,
        max_download_bytes: int = 5 * 1024 * 1024,
    ) -> None:
        self.username = (username or "").strip()
        self.password = password or ""
        self.timeout = timeout
        self.max_download_bytes = max_download_bytes
        self.driver: Optional[webdriver.Chrome] = None
        self._logged_in = False
        self._session_error: Optional[tuple[ScraperStatus, str]] = None

    def __enter__(self) -> "BasePlatformScraper":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying WebDriver session cleanly."""
        if self.driver is not None:
            try:
                self.driver.quit()
            except Exception as exc:
                logger.debug("Error closing %s driver: %s", self.platform, exc)
            finally:
                self.driver = None
                self._logged_in = False

    def _ensure_driver(self) -> webdriver.Chrome:
        if self.driver is None:
            self.driver = create_headless_chrome(timeout=self.timeout)
        return self.driver

    def fetch_profile(
        self, profile_url: str, save_path: Path, handle: str = ""
    ) -> ScrapedProfile:
        """Fetch profile metadata and avatar safely, never silently dropping errors."""
        raise NotImplementedError
