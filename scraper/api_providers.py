"""Optional official API provider adapters (used only when tokens are configured)."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

import requests

from scraper.base import ScrapedProfile, ScraperStatus
from services.security import SecurityValidationError, safe_download_image

logger = logging.getLogger(__name__)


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

    return ScrapedProfile(
        url=profile_url,
        platform="twitter",
        handle=user_data.get("username") or clean_handle,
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
