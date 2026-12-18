"""Instagram profile scraper with session reuse and explicit auth/block reporting."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

try:
    from selenium.common.exceptions import TimeoutException, WebDriverException
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support import expected_conditions as EC
    from selenium.webdriver.support.ui import WebDriverWait
except ImportError:  # pragma: no cover - lightweight cloud builds without Selenium
    TimeoutException = TimeoutError  # type: ignore
    WebDriverException = RuntimeError  # type: ignore
    By = None  # type: ignore
    EC = None  # type: ignore
    WebDriverWait = None  # type: ignore

from scraper.base import (
    BasePlatformScraper,
    ScrapedProfile,
    ScraperStatus,
    is_selenium_available,
)
from services.security import SecurityValidationError, safe_download_image, validate_external_url

logger = logging.getLogger(__name__)

_IG_IMAGE_DOMAINS = ("cdninstagram.com", "fbcdn.net", "instagram.com")


class InstagramScraper(BasePlatformScraper):
    """Context-managed Instagram scraper that logs in at most once per scan session."""

    platform = "instagram"

    def _login_once(self) -> Optional[tuple[ScraperStatus, str]]:
        if self._session_error is not None:
            return self._session_error
        if self._logged_in:
            return None
        if not is_selenium_available():
            self._session_error = (
                ScraperStatus.UNSUPPORTED,
                "Browser scraping unavailable in lightweight cloud deployment.",
            )
            return self._session_error
        if not self.username or not self.password:
            self._session_error = (
                ScraperStatus.UNCONFIGURED,
                "Instagram credentials not configured in environment.",
            )
            return self._session_error

        driver = self._ensure_driver()
        wait = WebDriverWait(driver, self.timeout)
        try:
            driver.get("https://www.instagram.com/accounts/login/")
            user_input = wait.until(EC.presence_of_element_located((By.NAME, "username")))
            pass_input = wait.until(EC.presence_of_element_located((By.NAME, "password")))
            user_input.clear()
            user_input.send_keys(self.username)
            pass_input.clear()
            pass_input.send_keys(self.password)
            submit_btn = wait.until(
                EC.element_to_be_clickable((By.XPATH, "//button[@type='submit']"))
            )
            submit_btn.click()

            wait.until(
                lambda d: "/accounts/login" not in d.current_url
                or "challenge" in d.current_url
                or "two_factor" in d.current_url
            )
            current = driver.current_url.lower()
            if any(flag in current for flag in ("challenge", "two_factor", "suspended", "consent")):
                self._session_error = (
                    ScraperStatus.BLOCKED,
                    "Instagram requested verification/challenge; automated login stopped.",
                )
                return self._session_error
            if "/accounts/login" in current:
                self._session_error = (
                    ScraperStatus.AUTH_REQUIRED,
                    "Instagram login did not succeed (invalid credentials or gate).",
                )
                return self._session_error

            self._logged_in = True
            return None
        except TimeoutException:
            self._session_error = (
                ScraperStatus.AUTH_REQUIRED,
                "Timed out waiting for Instagram login flow.",
            )
            return self._session_error
        except WebDriverException as exc:
            logger.warning("Instagram WebDriver login error: %s", exc)
            self._session_error = (
                ScraperStatus.ERROR,
                "Browser automation failed during Instagram login.",
            )
            return self._session_error

    def fetch_profile(
        self, profile_url: str, save_path: Path, handle: str = ""
    ) -> ScrapedProfile:
        try:
            safe_url = validate_external_url(
                profile_url, allowed_domains=("instagram.com",), require_https=True
            )
        except SecurityValidationError as exc:
            return ScrapedProfile(
                url=profile_url,
                platform="instagram",
                handle=handle,
                status=ScraperStatus.ERROR,
                error_message=str(exc),
            )

        login_issue = self._login_once()
        if login_issue is not None:
            status, msg = login_issue
            return ScrapedProfile(
                url=safe_url,
                platform="instagram",
                handle=handle,
                status=status,
                error_message=msg,
            )

        driver = self._ensure_driver()
        wait = WebDriverWait(driver, self.timeout)
        try:
            driver.get(safe_url)
            if "/accounts/login" in driver.current_url.lower():
                return ScrapedProfile(
                    url=safe_url,
                    platform="instagram",
                    handle=handle,
                    status=ScraperStatus.AUTH_REQUIRED,
                    error_message="Instagram redirected profile request to login gate.",
                )

            img_el = wait.until(
                EC.presence_of_element_located(
                    (
                        By.XPATH,
                        "//header//img[contains(@alt, 'profile picture') or contains(@alt, 'Profile photo')]",
                    )
                )
            )
            img_url = img_el.get_attribute("src") or ""
            display_name = ""
            bio = ""
            try:
                header_h1 = driver.find_elements(By.XPATH, "//header//span|//header//h1|//header//h2")
                texts = [el.text.strip() for el in header_h1 if el.text.strip()]
                if texts:
                    display_name = texts[0]
                    if len(texts) > 1:
                        bio = " ".join(texts[1:4])
            except Exception:
                pass

            resolved_url = self._resolved_profile_url(
                driver, safe_url, ("instagram.com", "www.instagram.com")
            )
            if not img_url:
                return ScrapedProfile(
                    url=resolved_url,
                    platform="instagram",
                    handle=handle,
                    display_name=display_name,
                    bio=bio,
                    status=ScraperStatus.ERROR,
                    error_message="Profile image element had no source URL.",
                )

            safe_download_image(
                img_url,
                Path(save_path),
                timeout=self.timeout,
                max_bytes=self.max_download_bytes,
                allowed_domains=_IG_IMAGE_DOMAINS,
            )
            return ScrapedProfile(
                url=resolved_url,
                platform="instagram",
                handle=handle,
                display_name=display_name,
                bio=bio,
                image_path=str(save_path),
                image_url=img_url,
                status=ScraperStatus.OK,
            )
        except TimeoutException:
            return ScrapedProfile(
                url=safe_url,
                platform="instagram",
                handle=handle,
                status=ScraperStatus.BLOCKED,
                error_message="Profile picture element not accessible (private, missing, or blocked).",
            )
        except (SecurityValidationError, WebDriverException) as exc:
            logger.warning("Instagram scrape failed for %s: %s", safe_url, exc)
            return ScrapedProfile(
                url=safe_url,
                platform="instagram",
                handle=handle,
                status=ScraperStatus.ERROR,
                error_message=str(exc),
            )


def download_instagram_profile_pic(
    profile_url: str,
    save_path: str | Path,
    username: str = "",
    password: str = "",
) -> ScrapedProfile:
    """Backwards-compatible single-call wrapper for downloading an Instagram profile picture."""
    with InstagramScraper(username=username, password=password) as scraper:
        return scraper.fetch_profile(profile_url, Path(save_path))
