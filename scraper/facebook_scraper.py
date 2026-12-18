"""Facebook profile scraper with session reuse, fixed image extraction, and safe downloads."""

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

_FB_IMAGE_DOMAINS = ("fbcdn.net", "fbsbx.com", "facebook.com")


class FacebookScraper(BasePlatformScraper):
    """Context-managed Facebook scraper with proper credential passing and image download."""

    platform = "facebook"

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
                "Facebook credentials not configured in environment.",
            )
            return self._session_error

        driver = self._ensure_driver()
        wait = WebDriverWait(driver, self.timeout)
        try:
            driver.get("https://www.facebook.com/login")
            email_el = wait.until(EC.presence_of_element_located((By.ID, "email")))
            pass_el = wait.until(EC.presence_of_element_located((By.ID, "pass")))
            login_btn = wait.until(EC.element_to_be_clickable((By.NAME, "login")))

            email_el.clear()
            email_el.send_keys(self.username)
            pass_el.clear()
            pass_el.send_keys(self.password)
            login_btn.click()

            wait.until(
                lambda d: "/login" not in d.current_url.lower()
                or "checkpoint" in d.current_url.lower()
                or "two_step" in d.current_url.lower()
            )
            current = driver.current_url.lower()
            if any(flag in current for flag in ("checkpoint", "two_step", "recover", "consent")):
                self._session_error = (
                    ScraperStatus.BLOCKED,
                    "Facebook requested security checkpoint/verification; automated login stopped.",
                )
                return self._session_error
            if "/login" in current:
                self._session_error = (
                    ScraperStatus.AUTH_REQUIRED,
                    "Facebook login did not succeed.",
                )
                return self._session_error

            self._logged_in = True
            return None
        except TimeoutException:
            self._session_error = (
                ScraperStatus.AUTH_REQUIRED,
                "Timed out waiting for Facebook login flow.",
            )
            return self._session_error
        except WebDriverException as exc:
            logger.warning("Facebook WebDriver login error: %s", exc)
            self._session_error = (
                ScraperStatus.ERROR,
                "Browser automation failed during Facebook login.",
            )
            return self._session_error

    def _extract_profile_image_url(self, driver) -> str:
        """Locate avatar image strictly inside Facebook's main profile header."""
        svg_elements = driver.find_elements(
            By.XPATH,
            "//div[@role='main']//*[local-name()='image' and contains(@*[local-name()='href'], 'scontent')]",
        )
        for el in svg_elements:
            href = el.get_attribute("xlink:href") or el.get_attribute("href")
            if href and "scontent" in href:
                return href

        img_elements = driver.find_elements(
            By.XPATH,
            "//div[@role='main']//img[contains(@src, 'scontent') and (@alt or @data-imgperflogname)]",
        )
        for el in img_elements:
            src = el.get_attribute("src")
            if src and "scontent" in src:
                return src
        return ""

    def fetch_profile(
        self, profile_url: str, save_path: Path, handle: str = ""
    ) -> ScrapedProfile:
        try:
            safe_url = validate_external_url(
                profile_url, allowed_domains=("facebook.com",), require_https=True
            )
        except SecurityValidationError as exc:
            return ScrapedProfile(
                url=profile_url,
                platform="facebook",
                handle=handle,
                status=ScraperStatus.ERROR,
                error_message=str(exc),
            )

        login_issue = self._login_once()
        if login_issue is not None:
            status, msg = login_issue
            return ScrapedProfile(
                url=safe_url,
                platform="facebook",
                handle=handle,
                status=status,
                error_message=msg,
            )

        driver = self._ensure_driver()
        wait = WebDriverWait(driver, self.timeout)
        try:
            driver.get(safe_url)
            wait.until(lambda d: d.execute_script("return document.readyState") == "complete")

            if "/login" in driver.current_url.lower():
                return ScrapedProfile(
                    url=safe_url,
                    platform="facebook",
                    handle=handle,
                    status=ScraperStatus.AUTH_REQUIRED,
                    error_message="Facebook redirected profile request to login wall.",
                )

            resolved_url = self._resolved_profile_url(
                driver, safe_url, ("facebook.com", "www.facebook.com", "m.facebook.com")
            )
            display_name = ""
            try:
                h1s = driver.find_elements(By.TAG_NAME, "h1")
                if h1s and h1s[0].text.strip():
                    display_name = h1s[0].text.strip()
            except Exception:
                pass

            img_url = self._extract_profile_image_url(driver)
            if not img_url:
                return ScrapedProfile(
                    url=resolved_url,
                    platform="facebook",
                    handle=handle,
                    display_name=display_name,
                    status=ScraperStatus.BLOCKED,
                    error_message="Could not locate accessible Facebook profile image.",
                )

            safe_download_image(
                img_url,
                Path(save_path),
                timeout=self.timeout,
                max_bytes=self.max_download_bytes,
                allowed_domains=_FB_IMAGE_DOMAINS,
            )
            return ScrapedProfile(
                url=resolved_url,
                platform="facebook",
                handle=handle,
                display_name=display_name,
                image_path=str(save_path),
                image_url=img_url,
                status=ScraperStatus.OK,
            )
        except (TimeoutException, SecurityValidationError, WebDriverException) as exc:
            logger.warning("Facebook scrape failed for %s: %s", safe_url, exc)
            return ScrapedProfile(
                url=safe_url,
                platform="facebook",
                handle=handle,
                status=ScraperStatus.ERROR,
                error_message=str(exc),
            )


def download_facebook_profile_pic(
    profile_url: str,
    save_path: str | Path,
    username: str = "",
    password: str = "",
) -> ScrapedProfile:
    """Backwards-compatible single-call wrapper for downloading a Facebook profile picture."""
    with FacebookScraper(username=username, password=password) as scraper:
        return scraper.fetch_profile(profile_url, Path(save_path))
