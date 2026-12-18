"""X (Twitter) profile scraper with session reuse, x.com support, and safe downloads."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

try:
    from selenium.common.exceptions import TimeoutException, WebDriverException
    from selenium.webdriver.common.by import By
    from selenium.webdriver.common.keys import Keys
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

_X_IMAGE_DOMAINS = ("pbs.twimg.com", "abs.twimg.com")


class TwitterScraper(BasePlatformScraper):
    """Context-managed X/Twitter scraper supporting x.com and twitter.com URLs."""

    platform = "twitter"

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
                "X/Twitter credentials not configured in environment.",
            )
            return self._session_error

        driver = self._ensure_driver()
        wait = WebDriverWait(driver, self.timeout)
        try:
            driver.get("https://x.com/i/flow/login")
            user_field = wait.until(EC.presence_of_element_located((By.NAME, "text")))
            user_field.clear()
            user_field.send_keys(self.username.lstrip("@"))
            user_field.send_keys(Keys.RETURN)

            # Check whether X asks for password or unusual-activity verification
            wait.until(
                lambda d: len(d.find_elements(By.NAME, "password")) > 0
                or "login" not in d.current_url.lower()
                or len(d.find_elements(By.XPATH, "//input[@data-testid='ocfEnterTextTextInput']")) > 0
            )
            if driver.find_elements(By.XPATH, "//input[@data-testid='ocfEnterTextTextInput']"):
                self._session_error = (
                    ScraperStatus.BLOCKED,
                    "X requested unusual-activity verification; automated login stopped.",
                )
                return self._session_error

            pass_fields = driver.find_elements(By.NAME, "password")
            if not pass_fields:
                self._session_error = (
                    ScraperStatus.AUTH_REQUIRED,
                    "X password field did not appear during login.",
                )
                return self._session_error

            pass_fields[0].send_keys(self.password)
            pass_fields[0].send_keys(Keys.RETURN)

            wait.until(lambda d: "/i/flow/login" not in d.current_url.lower())
            self._logged_in = True
            return None
        except TimeoutException:
            self._session_error = (
                ScraperStatus.AUTH_REQUIRED,
                "Timed out waiting for X login flow.",
            )
            return self._session_error
        except WebDriverException as exc:
            logger.warning("X WebDriver login error: %s", exc)
            self._session_error = (
                ScraperStatus.ERROR,
                "Browser automation failed during X login.",
            )
            return self._session_error

    def fetch_profile(
        self, profile_url: str, save_path: Path, handle: str = ""
    ) -> ScrapedProfile:
        try:
            safe_url = validate_external_url(
                profile_url, allowed_domains=("x.com", "twitter.com"), require_https=True
            )
        except SecurityValidationError as exc:
            return ScrapedProfile(
                url=profile_url,
                platform="twitter",
                handle=handle,
                status=ScraperStatus.ERROR,
                error_message=str(exc),
            )

        login_issue = self._login_once()
        if login_issue is not None:
            status, msg = login_issue
            return ScrapedProfile(
                url=safe_url,
                platform="twitter",
                handle=handle,
                status=status,
                error_message=msg,
            )

        driver = self._ensure_driver()
        wait = WebDriverWait(driver, self.timeout)
        try:
            driver.get(safe_url)
            display_name = ""
            bio = ""
            try:
                name_el = wait.until(
                    EC.presence_of_element_located(
                        (By.XPATH, "//div[@data-testid='UserName']//span")
                    )
                )
                display_name = name_el.text.strip()
            except TimeoutException:
                pass

            try:
                bio_el = driver.find_elements(By.XPATH, "//div[@data-testid='UserDescription']")
                if bio_el:
                    bio = bio_el[0].text.strip()
            except Exception:
                pass

            img_elements = driver.find_elements(
                By.XPATH,
                "//div[@data-testid='primaryColumn']//a[contains(@href, '/photo')]//img[contains(@src, 'profile_images')]"
                " | //div[@data-testid='primaryColumn']//div[starts-with(@data-testid, 'UserAvatar-Container-')]//img[contains(@src, 'profile_images')]",
            )
            resolved_url = self._resolved_profile_url(
                driver, safe_url, ("x.com", "www.x.com", "twitter.com", "www.twitter.com")
            )
            if not img_elements:
                return ScrapedProfile(
                    url=resolved_url,
                    platform="twitter",
                    handle=handle,
                    display_name=display_name,
                    bio=bio,
                    status=ScraperStatus.BLOCKED,
                    error_message="Profile image not accessible on X profile.",
                )

            img_url = img_elements[0].get_attribute("src") or ""
            img_url = img_url.replace("_normal.", "_400x400.")
            dest = Path(save_path)
            if dest.parent:
                dest.parent.mkdir(parents=True, exist_ok=True)
            safe_download_image(
                img_url,
                dest,
                timeout=self.timeout,
                max_bytes=self.max_download_bytes,
                allowed_domains=_X_IMAGE_DOMAINS,
            )
            return ScrapedProfile(
                url=resolved_url,
                platform="twitter",
                handle=handle,
                display_name=display_name,
                bio=bio,
                image_path=str(dest),
                image_url=img_url,
                status=ScraperStatus.OK,
            )
        except (TimeoutException, SecurityValidationError, WebDriverException) as exc:
            logger.warning("X scrape failed for %s: %s", safe_url, exc)
            return ScrapedProfile(
                url=safe_url,
                platform="twitter",
                handle=handle,
                status=ScraperStatus.ERROR,
                error_message=str(exc),
            )


def download_twitter_profile_pic(
    profile_url: str,
    save_path: str | Path,
    username: str = "",
    password: str = "",
) -> ScrapedProfile:
    """Backwards-compatible single-call wrapper for downloading an X/Twitter profile picture."""
    with TwitterScraper(username=username, password=password) as scraper:
        return scraper.fetch_profile(profile_url, Path(save_path))
