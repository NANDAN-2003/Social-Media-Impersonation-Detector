"""Optional official API provider adapters (used only when tokens are configured)."""

from __future__ import annotations

import html
import logging
import re
from html.parser import HTMLParser
from pathlib import Path
from typing import Dict, Iterable, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests

from scraper.base import ScrapedProfile, ScraperStatus
from services.security import (
    SecurityValidationError,
    safe_download_image,
    validate_external_url,
    verify_response_peer_ip,
)

logger = logging.getLogger(__name__)

_PUBLIC_PAGE_DOMAINS: Dict[str, Tuple[str, ...]] = {
    "instagram": ("instagram.com",),
    "facebook": ("facebook.com",),
    "twitter": ("x.com", "twitter.com"),
}

_PUBLIC_IMAGE_DOMAINS: Dict[str, Tuple[str, ...]] = {
    "instagram": ("cdninstagram.com", "fbcdn.net", "instagram.com"),
    "facebook": ("fbcdn.net", "fbsbx.com", "facebook.com"),
    "twitter": ("pbs.twimg.com", "abs.twimg.com"),
}

_PLACEHOLDER_IMAGE_MARKERS = (
    "rsrc.php",
    "static.xx.fbcdn.net",
    "default_profile_images",
    "/images/branding/",
    "ig-logo",
    "favicon",
)


class _OpenGraphParser(HTMLParser):
    """Minimal HTML parser extracting OpenGraph meta tags safely."""

    def __init__(self) -> None:
        super().__init__()
        self.meta: Dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag.lower() != "meta":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs if k}
        key = (attr_map.get("property") or attr_map.get("name") or "").strip().lower()
        val = attr_map.get("content", "").strip()
        if key.startswith("og:") and val and key not in self.meta:
            self.meta[key] = html.unescape(val)


def fetch_x_profile_official(
    handle: str,
    profile_url: str,
    save_path: Path,
    bearer_token: str,
    timeout: int = 12,
    max_download_bytes: int = 5 * 1024 * 1024,
) -> ScrapedProfile:
    """Fetch public X user metadata via official X API v2 when X_BEARER_TOKEN is provided."""
    clean_handle = (handle or "").strip().lstrip("@")
    if not bearer_token or not clean_handle:
        return ScrapedProfile(
            url=profile_url,
            platform="twitter",
            handle=clean_handle,
            status=ScraperStatus.UNCONFIGURED,
            error_message="X_BEARER_TOKEN not configured.",
        )

    endpoint = f"https://api.x.com/2/users/by/username/{clean_handle}"
    params = {"user.fields": "name,description,profile_image_url,verified"}
    headers = {"Authorization": f"Bearer {bearer_token}"}

    try:
        resp = requests.get(endpoint, params=params, headers=headers, timeout=timeout)
        if resp.status_code == 404:
            return ScrapedProfile(
                url=profile_url,
                platform="twitter",
                handle=clean_handle,
                status=ScraperStatus.NOT_FOUND,
                error_message="Account not found via X API.",
            )
        if resp.status_code in {401, 403}:
            return ScrapedProfile(
                url=profile_url,
                platform="twitter",
                handle=clean_handle,
                status=ScraperStatus.AUTH_REQUIRED,
                error_message=f"X API authorization failed (HTTP {resp.status_code}).",
            )
        if resp.status_code == 429:
            return ScrapedProfile(
                url=profile_url,
                platform="twitter",
                handle=clean_handle,
                status=ScraperStatus.BLOCKED,
                error_message="X API rate limit reached.",
            )
        resp.raise_for_status()
        payload = resp.json()
    except requests.RequestException as exc:
        logger.warning("X official API error for %s: %s", clean_handle, exc)
        return ScrapedProfile(
            url=profile_url,
            platform="twitter",
            handle=clean_handle,
            status=ScraperStatus.ERROR,
            error_message="X API request failed.",
        )

    user_data = payload.get("data")
    if not user_data:
        return ScrapedProfile(
            url=profile_url,
            platform="twitter",
            handle=clean_handle,
            status=ScraperStatus.NOT_FOUND,
            error_message="No user data returned by X API.",
        )

    img_url = (user_data.get("profile_image_url") or "").replace("_normal.", "_400x400.")
    saved_path: Optional[str] = None
    if img_url:
        try:
            safe_download_image(
                img_url,
                save_path,
                timeout=timeout,
                max_bytes=max_download_bytes,
                allowed_domains=("pbs.twimg.com", "abs.twimg.com"),
            )
            saved_path = str(save_path)
        except SecurityValidationError as exc:
            logger.warning("Skipping X avatar download: %s", exc)

    resolved_handle = user_data.get("username") or clean_handle
    return ScrapedProfile(
        url=f"https://x.com/{resolved_handle}" if resolved_handle else profile_url,
        platform="twitter",
        handle=resolved_handle,
        display_name=user_data.get("name") or "",
        bio=user_data.get("description") or "",
        image_path=saved_path,
        image_url=img_url or None,
        status=ScraperStatus.OK,
    )


def fetch_meta_profile_official(
    handle: str,
    profile_url: str,
    platform: str,
    save_path: Path,
    access_token: str,
    timeout: int = 12,
) -> ScrapedProfile:
    """Adapter stub for authorized Meta Graph API lookups when META_ACCESS_TOKEN is supplied.

    Note: Meta Graph API only permits querying Business Discovery or authorized pages,
    not arbitrary personal user profiles.
    """
    if not access_token:
        return ScrapedProfile(
            url=profile_url,
            platform=platform,
            handle=handle,
            status=ScraperStatus.UNCONFIGURED,
            error_message="META_ACCESS_TOKEN not configured.",
        )

    # Return clear diagnostic if token is present but personal-profile discovery isn't supported
    # without an IG Business Account ID.
    return ScrapedProfile(
        url=profile_url,
        platform=platform,
        handle=handle,
        status=ScraperStatus.UNSUPPORTED,
        error_message=(
            "Meta Graph API requires a configured Instagram Business Account ID for "
            "Business Discovery; personal profiles are not queryable via Graph API."
        ),
    )


def fetch_public_profile_metadata(
    profile_url: str,
    platform: str,
    save_path: Path,
    handle: str = "",
    timeout: int = 10,
    max_download_bytes: int = 5 * 1024 * 1024,
    session: Optional[requests.Session] = None,
) -> ScrapedProfile:
    """Fetch public OpenGraph metadata (og:image, og:title, og:description) without login bypass."""
    plat = (platform or "").lower()
    page_domains = _PUBLIC_PAGE_DOMAINS.get(plat)
    img_domains = _PUBLIC_IMAGE_DOMAINS.get(plat)
    if not page_domains or not img_domains:
        return ScrapedProfile(
            url=profile_url,
            platform=plat,
            handle=handle,
            status=ScraperStatus.UNSUPPORTED,
            error_message=f"Public metadata fetch not supported for {plat}.",
        )

    try:
        current_url = validate_external_url(
            profile_url,
            allowed_domains=page_domains,
            require_https=True,
            check_dns=(session is None),
        )
    except SecurityValidationError as exc:
        return ScrapedProfile(
            url=profile_url,
            platform=plat,
            handle=handle,
            status=ScraperStatus.ERROR,
            error_message=str(exc),
        )

    http = session or requests.Session()
    headers = {"User-Agent": "Mozilla/5.0"}

    resp = None
    try:
        for _ in range(4):
            resp = http.get(
                current_url,
                headers=headers,
                timeout=timeout,
                stream=True,
                allow_redirects=False,
            )
            if resp.is_redirect or resp.is_permanent_redirect:
                loc = resp.headers.get("Location")
                resp.close()
                if not loc:
                    return ScrapedProfile(
                        url=profile_url,
                        platform=plat,
                        handle=handle,
                        status=ScraperStatus.BLOCKED,
                        error_message="Profile redirected without target location.",
                    )
                next_url = urljoin(current_url, loc)
                lowered_next = next_url.lower()
                if any(gate in lowered_next for gate in ("/login", "/accounts/login", "/checkpoint", "/i/flow/login")):
                    return ScrapedProfile(
                        url=profile_url,
                        platform=plat,
                        handle=handle,
                        status=ScraperStatus.AUTH_REQUIRED,
                        error_message=f"{plat.title()} requires authentication to view this profile.",
                    )
                current_url = validate_external_url(
                    next_url,
                    allowed_domains=page_domains,
                    require_https=True,
                    check_dns=(session is None),
                )
                continue
            break
        else:
            return ScrapedProfile(
                url=profile_url,
                platform=plat,
                handle=handle,
                status=ScraperStatus.BLOCKED,
                error_message="Too many redirects while loading public profile.",
            )

        if resp is None:
            return ScrapedProfile(
                url=profile_url,
                platform=plat,
                handle=handle,
                status=ScraperStatus.ERROR,
                error_message="No response received fetching public profile.",
            )
        if session is None:
            verify_response_peer_ip(resp)
        if resp.status_code in {401, 403, 429, 999}:
            status = (
                ScraperStatus.AUTH_REQUIRED
                if resp is not None and resp.status_code in {401, 403}
                else ScraperStatus.BLOCKED
            )
            return ScrapedProfile(
                url=profile_url,
                platform=plat,
                handle=handle,
                status=status,
                error_message=f"{plat.title()} blocked public preview (HTTP {resp.status_code if resp else 'N/A'}).",
            )
        if resp.status_code == 404:
            return ScrapedProfile(
                url=profile_url,
                platform=plat,
                handle=handle,
                status=ScraperStatus.NOT_FOUND,
                error_message="Profile not found.",
            )
        if resp.status_code != 200:
            return ScrapedProfile(
                url=profile_url,
                platform=plat,
                handle=handle,
                status=ScraperStatus.ERROR,
                error_message=f"Unexpected HTTP {resp.status_code} fetching public profile.",
            )

        chunks = []
        total = 0
        max_html_bytes = 512 * 1024
        for chunk in resp.iter_content(chunk_size=16384):
            if not chunk:
                continue
            chunks.append(chunk)
            total += len(chunk)
            if total >= max_html_bytes:
                break
        raw_html = b"".join(chunks).decode("utf-8", errors="replace")
    except (SecurityValidationError, requests.RequestException) as exc:
        logger.debug("Public metadata fetch failed for %s: %s", profile_url, exc)
        return ScrapedProfile(
            url=profile_url,
            platform=plat,
            handle=handle,
            status=ScraperStatus.ERROR,
            error_message="Public profile metadata request failed.",
        )
    finally:
        if resp is not None:
            resp.close()

    parser = _OpenGraphParser()
    try:
        parser.feed(raw_html)
    except Exception:
        pass

    og_title = parser.meta.get("og:title", "").strip()
    og_desc = parser.meta.get("og:description", "").strip()
    og_img = parser.meta.get("og:image:secure_url") or parser.meta.get("og:image") or ""
    if plat == "twitter" and "_normal." in og_img:
        og_img = og_img.replace("_normal.", "_400x400.")

    # Ignore generic login pages or default platform icons
    lowered_title = og_title.lower()
    if any(gate in lowered_title for gate in ("log in", "login", "sign up to see")):
        og_title = ""
    elif og_title:
        og_title = re.split(
            r"\s+(?:[•|\-|—]\s+|\bon X\b)|\s*\(@", og_title, maxsplit=1
        )[0].strip()
    if any(marker in og_img.lower() for marker in _PLACEHOLDER_IMAGE_MARKERS):
        og_img = ""

    if not og_img:
        return ScrapedProfile(
            url=profile_url,
            platform=plat,
            handle=handle,
            display_name=og_title,
            bio=og_desc,
            status=ScraperStatus.AUTH_REQUIRED,
            error_message=f"No public avatar exposed by {plat.title()} for this profile.",
        )

    try:
        safe_download_image(
            og_img,
            Path(save_path),
            timeout=timeout,
            max_bytes=max_download_bytes,
            allowed_domains=img_domains,
            session=session,
        )
    except SecurityValidationError as exc:
        logger.debug("Public og:image download rejected for %s: %s", profile_url, exc)
        return ScrapedProfile(
            url=profile_url,
            platform=plat,
            handle=handle,
            display_name=og_title,
            bio=og_desc,
            status=ScraperStatus.ERROR,
            error_message=str(exc),
        )

    return ScrapedProfile(
        url=current_url,
        platform=plat,
        handle=handle,
        display_name=og_title,
        bio=og_desc,
        image_path=str(save_path),
        image_url=og_img,
        status=ScraperStatus.OK,
    )
