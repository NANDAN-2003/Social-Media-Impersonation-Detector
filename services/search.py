"""Social profile search, strict URL normalization, and candidate discovery."""

from __future__ import annotations

import logging
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

import requests

from services.security import (
    SecurityValidationError,
    host_matches_domain,
    redact_secrets,
    validate_external_url,
)

logger = logging.getLogger(__name__)

_INSTAGRAM_HOSTS = ("instagram.com", "www.instagram.com")
_FACEBOOK_HOSTS = ("facebook.com", "www.facebook.com", "m.facebook.com", "mbasic.facebook.com")
_TWITTER_HOSTS = ("twitter.com", "www.twitter.com", "x.com", "www.x.com")
_LINKEDIN_HOSTS = ("linkedin.com", "www.linkedin.com")

_INSTAGRAM_RESERVED = {
    "explore",
    "accounts",
    "p",
    "popular",
    "reel",
    "reels",
    "tv",
    "stories",
    "about",
    "directory",
    "legal",
    "developer",
    "static",
    "oauth",
    "privacy",
}

_FACEBOOK_RESERVED = {
    "groups",
    "events",
    "watch",
    "pages",
    "marketplace",
    "media",
    "login",
    "help",
    "share",
    "sharer",
    "sharer.php",
    "reel",
    "reels",
    "photo",
    "photo.php",
    "policies",
    "privacy",
    "stories",
    "gaming",
    "ads",
}

_TWITTER_RESERVED = {
    "i",
    "home",
    "explore",
    "search",
    "login",
    "logout",
    "signup",
    "intent",
    "hashtag",
    "settings",
    "notifications",
    "messages",
    "compose",
    "privacy",
    "tos",
    "mob_idsync_click",
    "oauth",
    "account",
    "ads",
    "analytics",
    "help",
    "about",
}

_LINKEDIN_RESERVED_PREFIXES = {"jobs", "posts", "pulse", "learning", "feed", "share", "legal"}


class SearchError(RuntimeError):
    """Raised when SerpAPI search fails or returns an API error."""


@dataclass
class SearchCandidate:
    """Represents a discovered or manually supplied social media profile candidate."""

    url: str
    platform: str
    handle: str = ""
    title: str = ""
    snippet: str = ""
    source: str = "serpapi"
    thumbnail_url: str = ""


@dataclass
class SearchExecutionResult:
    """Structured discovery output tracking queried sources and partial warnings."""

    candidates: List[SearchCandidate] = field(default_factory=list)
    sources_queried: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


def _clean_path_parts(path: str) -> List[str]:
    return [p for p in (path or "").strip("/").split("/") if p]


def normalize_instagram_profile(url: str) -> Optional[Tuple[str, str]]:
    """Return (canonical_url, handle) for an Instagram profile URL, or None."""
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in {"http", "https"}:
        return None
    if not host_matches_domain(parsed.hostname or "", _INSTAGRAM_HOSTS):
        return None
    parts = _clean_path_parts(parsed.path)
    if len(parts) != 1:
        return None
    handle = parts[0]
    if handle.lower() in _INSTAGRAM_RESERVED:
        return None
    if not re.match(r"^[a-zA-Z0-9._]{1,40}$", handle):
        return None
    return f"https://www.instagram.com/{handle}/", handle


def normalize_facebook_profile(url: str) -> Optional[Tuple[str, str]]:
    """Return (canonical_url, handle) for a Facebook profile/page URL, or None."""
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in {"http", "https"}:
        return None
    if not host_matches_domain(parsed.hostname or "", _FACEBOOK_HOSTS):
        return None

    parts = _clean_path_parts(parsed.path)
    if not parts:
        return None

    first = parts[0].lower()
    if first == "profile.php":
        query_id = parse_qs(parsed.query).get("id", [""])[0].strip()
        if query_id.isdigit():
            return f"https://www.facebook.com/profile.php?id={query_id}", query_id
        return None

    if first == "people" and len(parts) >= 2:
        handle = parts[1]
        suffix = "/".join(parts[1:3])
        return f"https://www.facebook.com/people/{suffix}", handle

    if first == "p" and len(parts) == 2:
        slug = parts[1]
        if re.match(r"^[a-zA-Z0-9._-]{2,120}$", slug):
            return f"https://www.facebook.com/p/{slug}/", slug
        return None

    if first in _FACEBOOK_RESERVED or len(parts) > 1:
        return None

    handle = parts[0]
    if not re.match(r"^[a-zA-Z0-9._-]{2,80}$", handle):
        return None
    return f"https://www.facebook.com/{handle}/", handle


def normalize_twitter_profile(url: str) -> Optional[Tuple[str, str]]:
    """Return (canonical_url, handle) for an X/Twitter profile URL, or None."""
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in {"http", "https"}:
        return None
    if not host_matches_domain(parsed.hostname or "", _TWITTER_HOSTS):
        return None
    parts = _clean_path_parts(parsed.path)
    if len(parts) != 1:
        return None
    handle = parts[0].lstrip("@")
    if handle.lower() in _TWITTER_RESERVED:
        return None
    if not re.match(r"^[a-zA-Z0-9_]{1,20}$", handle):
        return None
    return f"https://x.com/{handle}", handle


def normalize_linkedin_profile(url: str) -> Optional[Tuple[str, str]]:
    """Return (canonical_url, handle) for a LinkedIn profile/company URL, or None."""
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in {"http", "https"}:
        return None
    if not host_matches_domain(parsed.hostname or "", _LINKEDIN_HOSTS):
        return None
    parts = _clean_path_parts(parsed.path)
    if len(parts) < 2:
        return None
    section, slug = parts[0].lower(), parts[1]
    if section in _LINKEDIN_RESERVED_PREFIXES:
        return None
    if section not in {"in", "pub", "company"}:
        return None
    if section == "pub" and slug.lower() == "dir":
        return None
    return f"https://www.linkedin.com/{section}/{slug}", slug


def classify_social_url(url: str) -> Optional[Tuple[str, str, str]]:
    """Classify and normalize a social URL into (platform, canonical_url, handle)."""
    for platform, normalizer in (
        ("instagram", normalize_instagram_profile),
        ("facebook", normalize_facebook_profile),
        ("twitter", normalize_twitter_profile),
        ("linkedin", normalize_linkedin_profile),
    ):
        res = normalizer(url)
        if res is not None:
            canonical_url, handle = res
            return platform, canonical_url, handle
    return None


def filter_instagram_profiles(urls: Iterable[str]) -> List[str]:
    """Return deduplicated, valid Instagram profile URLs."""
    seen = set()
    clean_urls: List[str] = []
    for url in urls:
        res = normalize_instagram_profile(url)
        if res and res[0] not in seen:
            seen.add(res[0])
            clean_urls.append(res[0])
    return clean_urls


def filter_facebook_profiles(urls: Iterable[str]) -> List[str]:
    """Return deduplicated, valid Facebook profile/page URLs."""
    seen = set()
    clean_urls: List[str] = []
    for url in urls:
        res = normalize_facebook_profile(url)
        if res and res[0] not in seen:
            seen.add(res[0])
            clean_urls.append(res[0])
    return clean_urls


def parse_manual_profile_urls(raw_text: str, max_results: int = 10) -> List[SearchCandidate]:
    """Parse newline- or comma-separated profile URLs submitted manually by the user."""
    if not raw_text:
        return []
    tokens = re.split(r"[\r\n,]+", raw_text)
    candidates: List[SearchCandidate] = []
    seen = set()
    for token in tokens:
        url = token.strip()
        if not url:
            continue
        classified = classify_social_url(url)
        if not classified:
            continue
        platform, canonical_url, handle = classified
        key = canonical_url.lower()
        if key in seen:
            continue
        seen.add(key)
        candidates.append(
            SearchCandidate(
                url=canonical_url,
                platform=platform,
                handle=handle,
                title=f"Manual URL ({handle})",
                snippet="",
                source="manual",
            )
        )
        if len(candidates) >= max_results:
            break
    return candidates


def _is_no_results_error(error_msg: str) -> bool:
    """Return True when SerpAPI reports an empty Google result set rather than an API failure."""
    lowered = (error_msg or "").strip().lower()
    return (
        "hasn't returned any results" in lowered
        or "has not returned any results" in lowered
        or "didn't match any" in lowered
    )


def build_search_query(
    name: str,
    username: str = "",
    site_filter: str = "",
    strict_linkedin: bool = False,
    quote_name: bool = True,
) -> str:
    """Build a targeted Google search query for one or more social platforms."""
    terms = []
    clean_name = (name or "").strip()
    if clean_name:
        if quote_name and " " in clean_name:
            terms.append(f'"{clean_name}"')
        else:
            terms.append(clean_name)
        # If full name ends with a single-letter initial (e.g. "Devanandanan c"),
        # include the longer root name on visual platforms so handles without initials match.
        parts = [p for p in clean_name.split() if len(p) >= 4]
        if not strict_linkedin and len(clean_name.split()) > 1 and len(parts) == 1:
            terms.append(parts[0])

    if not strict_linkedin and username.strip():
        clean_handle = username.strip().lstrip("@")
        if clean_handle and clean_handle.lower() != clean_name.lower():
            terms.append(clean_handle)

    deduped_terms = list(dict.fromkeys(terms))
    if len(deduped_terms) > 1:
        subject = f"({' OR '.join(deduped_terms)})"
    elif deduped_terms:
        subject = deduped_terms[0]
    else:
        subject = ""

    sites = site_filter or (
        "site:facebook.com OR site:instagram.com OR site:twitter.com "
        "OR site:x.com OR site:linkedin.com"
    )
    sites_expr = f"({sites})" if " OR " in sites else sites
    return f"{subject} {sites_expr}" if subject else sites_expr


def _fetch_serpapi_platform_results(
    query: str,
    api_key: str,
    num: int,
    timeout: int,
    http,
    allowed_platform: Optional[str] = None,
    cap: int = 4,
) -> List[SearchCandidate]:
    url = "https://serpapi.com/search.json"
    params = {
        "engine": "google",
        "q": query,
        "num": max(5, min(num, 20)),
        "api_key": api_key,
    }
    try:
        response = http.get(url, params=params, timeout=timeout)
        response.raise_for_status()
        data = response.json()
    except requests.RequestException as exc:
        safe_msg = redact_secrets(str(exc), [api_key])
        logger.warning("SerpAPI request failed: %s", safe_msg)
        raise SearchError(f"Search request failed: {safe_msg}") from exc
    except ValueError as exc:
        raise SearchError("Search provider returned invalid JSON.") from exc

    if isinstance(data, dict) and data.get("error"):
        err_msg = str(data["error"])
        if _is_no_results_error(err_msg):
            return []
        raise SearchError(f"Search API error: {err_msg}")

    candidates: List[SearchCandidate] = []
    seen = set()
    for result in data.get("organic_results", []):
        raw_link = result.get("link", "")
        classified = classify_social_url(raw_link)
        if not classified:
            continue
        platform, canonical_url, handle = classified
        if allowed_platform and platform != allowed_platform:
            continue
        key = canonical_url.lower()
        if key in seen:
            continue
        seen.add(key)
        candidates.append(
            SearchCandidate(
                url=canonical_url,
                platform=platform,
                handle=handle,
                title=(result.get("title") or "").strip(),
                snippet=(result.get("snippet") or "").strip(),
                source="serpapi",
            )
        )
        if len(candidates) >= cap:
            break
    return candidates


def search_social_candidates(
    name: str,
    username: str = "",
    api_key: str = "",
    max_results: int = 12,
    timeout: int = 12,
    session: Optional[requests.Session] = None,
    platforms: Optional[Iterable[str]] = None,
) -> List[SearchCandidate]:
    """Search Google via SerpAPI across selected social platforms cleanly."""
    service = PlatformSearchService(api_key=api_key, timeout=timeout, session=session)
    res = service.search_text_profiles(
        name=name,
        username=username,
        platforms=platforms,
        max_results=max_results,
        raise_if_all_fail=True,
    )
    return res.candidates


class PlatformSearchService:
    """Unified discovery service supporting text discovery, reverse-image URL search, and manual URLs."""

    _DEFAULT_PLATFORMS = ("instagram", "facebook", "twitter", "linkedin")
    _PLATFORM_SPECS = {
        "instagram": ("site:instagram.com", False, 8),
        "facebook": ("site:facebook.com", False, 8),
        "twitter": ("site:x.com OR site:twitter.com", False, 8),
        "linkedin": ("site:linkedin.com", True, 4),
    }
    _PLATFORM_KEYWORDS = {
        "instagram": "instagram",
        "facebook": "facebook",
        "twitter": "twitter",
        "linkedin": "linkedin",
    }

    def __init__(
        self,
        api_key: str = "",
        timeout: int = 12,
        session: Optional[requests.Session] = None,
    ) -> None:
        self.api_key = (api_key or "").strip()
        self.timeout = timeout
        self.session = session

    def _normalize_platforms(self, platforms: Optional[Iterable[str]]) -> List[str]:
        if not platforms:
            return list(self._DEFAULT_PLATFORMS)
        selected = [p.strip().lower() for p in platforms if p and p.strip().lower() in self._PLATFORM_SPECS]
        return selected or list(self._DEFAULT_PLATFORMS)

    def search_text_profiles(
        self,
        name: str = "",
        username: str = "",
        platforms: Optional[Iterable[str]] = None,
        max_results: int = 12,
        raise_if_all_fail: bool = False,
        username_only: bool = False,
    ) -> SearchExecutionResult:
        """Query SerpAPI across selected platforms without letting one platform crowd out others."""
        if not self.api_key:
            raise SearchError("SERPAPI_KEY is not configured in environment.")

        selected = self._normalize_platforms(platforms)
        http = self.session or requests
        effective_name = "" if username_only else name
        effective_timeout = self.timeout if self.session is not None else max(self.timeout, 25)

        def _build_keyword_queries(plat: str) -> List[str]:
            kw = self._PLATFORM_KEYWORDS[plat]
            clean_name = effective_name.strip()
            clean_user = username.strip().lstrip("@")
            queries: List[str] = []
            if clean_name:
                quoted = f'"{clean_name}"' if " " in clean_name else clean_name
                queries.append(f"{quoted} {kw}")
            # Search explicit username before broad unquoted name so handle lookalikes aren't crowded out
            if clean_user and clean_user.lower() != clean_name.lower():
                queries.append(f"{clean_user} {kw}")
            if clean_name and " " in clean_name:
                queries.append(f"{clean_name} {kw}")
            return list(dict.fromkeys(queries))

        def _merge_unique(
            target: List[SearchCandidate], incoming: List[SearchCandidate], cap: int
        ) -> None:
            seen_urls = {c.url.lower() for c in target}
            for item in incoming:
                key = item.url.lower()
                if key not in seen_urls:
                    seen_urls.add(key)
                    target.append(item)
                    if len(target) >= cap:
                        break

        def _run_spec(plat: str) -> List[SearchCandidate]:
            site_filter, strict_li, spec_cap = self._PLATFORM_SPECS[plat]
            cap = 2 if (plat == "linkedin" and max_results <= 12) else spec_cap
            fetch_num = 15 if cap > 4 else 10
            strict_flag = strict_li and not username_only
            q = build_search_query(
                effective_name,
                username,
                site_filter=site_filter,
                strict_linkedin=strict_flag,
            )
            results: List[SearchCandidate] = []
            first_error: Optional[SearchError] = None
            try:
                results = _fetch_serpapi_platform_results(
                    query=q,
                    api_key=self.api_key,
                    num=fetch_num,
                    timeout=effective_timeout,
                    http=http,
                    allowed_platform=plat,
                    cap=cap,
                )
            except SearchError as exc:
                # Propagate real API errors (bad key, invalid JSON), but allow keyword fallback on timeout
                if "Search API error:" in str(exc) or "invalid JSON" in str(exc):
                    raise
                first_error = exc

            # If a strict quoted multi-word LinkedIn query returned nothing, retry unquoted once
            if not results and first_error is None and strict_flag and " " in effective_name.strip():
                fallback_q = build_search_query(
                    effective_name,
                    username,
                    site_filter=site_filter,
                    strict_linkedin=True,
                    quote_name=False,
                )
                if fallback_q != q:
                    results = _fetch_serpapi_platform_results(
                        query=fallback_q,
                        api_key=self.api_key,
                        num=fetch_num,
                        timeout=effective_timeout,
                        http=http,
                        allowed_platform=plat,
                        cap=cap,
                    )

            # Fallback to plain keyword queries without site:/OR when Google suppresses site: operators
            if not results:
                for kw_q in _build_keyword_queries(plat):
                    try:
                        kw_hits = _fetch_serpapi_platform_results(
                            query=kw_q,
                            api_key=self.api_key,
                            num=fetch_num,
                            timeout=effective_timeout,
                            http=http,
                            allowed_platform=plat,
                            cap=cap,
                        )
                        _merge_unique(results, kw_hits, cap)
                        if len(results) >= cap:
                            break
                    except SearchError as exc:
                        if first_error is None:
                            first_error = exc
                if not results and first_error is not None:
                    raise first_error

            return results

        per_platform: Dict[str, List[SearchCandidate]] = {}
        sources_queried: List[str] = []
        warnings: List[str] = []
        errors: List[str] = []

        if self.session is not None:
            for plat in selected:
                sources_queried.append(f"SerpAPI Google Search ({plat})")
                try:
                    per_platform[plat] = _run_spec(plat)
                except SearchError as exc:
                    errors.append(f"{plat}: {exc}")
        else:
            with ThreadPoolExecutor(max_workers=len(selected)) as pool:
                futures = {pool.submit(_run_spec, plat): plat for plat in selected}
                for fut, plat in futures.items():
                    sources_queried.append(f"SerpAPI Google Search ({plat})")
                    try:
                        per_platform[plat] = fut.result()
                    except SearchError as exc:
                        errors.append(f"{plat}: {exc}")

        if len(errors) == len(selected) and errors:
            if raise_if_all_fail:
                raise SearchError(errors[0].split(": ", 1)[-1])
            warnings.append(f"Web discovery failed across platforms: {errors[0]}")
        elif errors:
            warnings.append("Partial search errors: " + "; ".join(errors))

        candidates: List[SearchCandidate] = []
        seen = set()
        idx = 0
        while len(candidates) < max_results:
            added_this_round = False
            for plat in selected:
                bucket = per_platform.get(plat, [])
                if idx < len(bucket):
                    cand = bucket[idx]
                    key = cand.url.lower()
                    if key not in seen:
                        seen.add(key)
                        candidates.append(cand)
                        if len(candidates) >= max_results:
                            break
                    added_this_round = True
            if not added_this_round:
                break
            idx += 1

        return SearchExecutionResult(
            candidates=candidates,
            sources_queried=sources_queried,
            warnings=warnings,
        )

    def search_reverse_image_url(
        self,
        image_url: str,
        platforms: Optional[Iterable[str]] = None,
        max_results: int = 12,
    ) -> SearchExecutionResult:
        """Query SerpAPI Google Reverse Image using a publicly accessible image URL."""
        if not self.api_key:
            return SearchExecutionResult(
                candidates=[],
                sources_queried=[],
                warnings=["SERPAPI_KEY not configured for reverse-image web search."],
            )
        try:
            safe_img_url = validate_external_url(
                image_url,
                allowed_domains=None,
                require_https=False,
                check_dns=(self.session is None),
            )
        except SecurityValidationError as exc:
            return SearchExecutionResult(
                candidates=[],
                sources_queried=[],
                warnings=[f"Invalid public reference image URL: {exc}"],
            )

        selected = set(self._normalize_platforms(platforms))
        http = self.session or requests
        sources_queried = ["SerpAPI Google Reverse Image"]
        try:
            resp = http.get(
                "https://serpapi.com/search.json",
                params={
                    "engine": "google_reverse_image",
                    "image_url": safe_img_url,
                    "api_key": self.api_key,
                },
                timeout=self.timeout,
            )
            resp.raise_for_status()
            data = resp.json()
        except requests.RequestException as exc:
            safe_msg = redact_secrets(str(exc), [self.api_key])
            return SearchExecutionResult(
                candidates=[],
                sources_queried=sources_queried,
                warnings=[f"Reverse-image search failed: {safe_msg}"],
            )
        except ValueError:
            return SearchExecutionResult(
                candidates=[],
                sources_queried=sources_queried,
                warnings=["Reverse-image search returned invalid JSON."],
            )

        if isinstance(data, dict) and data.get("error"):
            err_msg = str(data["error"])
            if _is_no_results_error(err_msg):
                return SearchExecutionResult(
                    candidates=[],
                    sources_queried=sources_queried,
                    warnings=[],
                )
            return SearchExecutionResult(
                candidates=[],
                sources_queried=sources_queried,
                warnings=[f"Reverse-image API error: {err_msg}"],
            )

        raw_items = (
            list(data.get("image_results", []))
            + list(data.get("inline_images", []))
            + list(data.get("organic_results", []))
        )
        candidates: List[SearchCandidate] = []
        seen = set()
        for item in raw_items:
            raw_link = item.get("link") or item.get("source") or ""
            classified = classify_social_url(raw_link)
            if not classified:
                continue
            platform, canonical_url, handle = classified
            if platform not in selected:
                continue
            key = canonical_url.lower()
            if key in seen:
                continue
            seen.add(key)
            candidates.append(
                SearchCandidate(
                    url=canonical_url,
                    platform=platform,
                    handle=handle,
                    title=(item.get("title") or "").strip(),
                    snippet=(item.get("snippet") or "").strip(),
                    source="serpapi_reverse_image",
                    thumbnail_url=(item.get("thumbnail") or "").strip(),
                )
            )
            if len(candidates) >= max_results:
                break

        return SearchExecutionResult(
            candidates=candidates,
            sources_queried=sources_queried,
            warnings=[],
        )

    def find_profile_thumbnails(
        self,
        candidates: List[SearchCandidate],
        name: str = "",
        username: str = "",
    ) -> Dict[str, str]:
        """Look up Google Images thumbnails matching specific candidate profile URLs."""
        if not self.api_key or not candidates:
            return {}

        target_by_canon: Dict[str, str] = {}
        platforms_needed: List[str] = []
        for c in candidates:
            if c.platform in self._PLATFORM_KEYWORDS:
                target_by_canon[c.url.lower()] = c.url
                if c.platform not in platforms_needed:
                    platforms_needed.append(c.platform)

        if not platforms_needed:
            return {}

        clean_name = (name or "").strip()
        clean_user = (username or "").strip().lstrip("@")
        http = self.session or requests
        eff_timeout = self.timeout if self.session is not None else max(self.timeout, 15)

        def _query_platform(plat: str) -> Dict[str, str]:
            kw = self._PLATFORM_KEYWORDS[plat]
            subject = clean_name or clean_user
            if not subject:
                first_cand = next((c for c in candidates if c.platform == plat), None)
                subject = (first_cand.handle if first_cand else "") or ""
            if not subject:
                return {}
            q = f'"{subject}" {kw}' if " " in subject else f"{subject} {kw}"
            try:
                resp = http.get(
                    "https://serpapi.com/search.json",
                    params={"engine": "google_images", "q": q, "api_key": self.api_key},
                    timeout=eff_timeout,
                )
                resp.raise_for_status()
                data = resp.json()
            except Exception as exc:
                logger.debug("Google Images thumbnail lookup failed for %s: %s", plat, exc)
                return {}

            found: Dict[str, str] = {}
            for item in data.get("images_results", []):
                thumb = (item.get("thumbnail") or "").strip()
                if not thumb:
                    continue
                orig_img = (item.get("original") or "").lower()
                if plat == "linkedin" and orig_img and (
                    "profile-displayphoto" not in orig_img
                    and "profile-framedphoto" not in orig_img
                ):
                    continue
                classified = classify_social_url(item.get("link") or "")
                if not classified:
                    continue
                _, canonical_url, _ = classified
                orig_url = target_by_canon.get(canonical_url.lower())
                if orig_url and orig_url not in found:
                    found[orig_url] = thumb
            return found

        matched: Dict[str, str] = {}
        if self.session is not None or len(platforms_needed) == 1:
            for plat in platforms_needed:
                matched.update(_query_platform(plat))
        else:
            with ThreadPoolExecutor(max_workers=len(platforms_needed)) as pool:
                for res in pool.map(_query_platform, platforms_needed):
                    matched.update(res)
        return matched


def search_social_links(
    query: str,
    api_key: str = "",
    timeout: int = 12,
) -> List[str]:
    """Backwards-compatible helper returning filtered social profile URLs for a query."""
    if not api_key:
        return []
    response = requests.get(
        "https://serpapi.com/search.json",
        params={"engine": "google", "q": query, "api_key": api_key},
        timeout=timeout,
    )
    response.raise_for_status()
    data = response.json()
    links: List[str] = []
    seen = set()
    for result in data.get("organic_results", []):
        classified = classify_social_url(result.get("link", ""))
        if classified:
            canonical = classified[1]
            if canonical.lower() not in seen:
                seen.add(canonical.lower())
                links.append(canonical)
    return links


def generate_probe_candidates(
    username: str = "",
    name: str = "",
    platforms: Optional[Iterable[str]] = None,
) -> List[SearchCandidate]:
    """Build direct public profile probe candidates for handles that may not be Google-indexed."""
    clean_user = (username or "").strip().lstrip("@").lower()
    raw_handles: List[str] = []
    if clean_user:
        raw_handles.extend(
            [
                clean_user,
                f"{clean_user}_official",
                f"{clean_user}.official",
                f"real_{clean_user}",
                f"{clean_user}_",
                f"iam{clean_user}",
            ]
        )
    if name.strip():
        tokens = [re.sub(r"[^a-z0-9]", "", t.lower()) for t in name.split()]
        tokens = [t for t in tokens if t]
        if len(tokens) >= 2:
            joined = "".join(tokens)
            raw_handles.extend([joined, f"{tokens[0]}.{tokens[-1]}"])
        elif tokens and len(tokens[0]) >= 4:
            raw_handles.append(tokens[0])

    handles = list(dict.fromkeys(h for h in raw_handles if h))
    if not handles:
        return []

    selected = [
        p.strip().lower()
        for p in (platforms or ("instagram", "facebook", "twitter"))
        if p and p.strip().lower() in {"instagram", "facebook", "twitter"}
    ]
    if not selected:
        return []

    url_templates = {
        "instagram": lambda h: f"https://www.instagram.com/{h}/",
        "facebook": lambda h: f"https://www.facebook.com/{h}/",
        "twitter": lambda h: f"https://x.com/{h.replace('.', '_')}",
    }

    probes: List[SearchCandidate] = []
    seen = set()
    for handle in handles:
        for plat in selected:
            raw_url = url_templates[plat](handle)
            classified = classify_social_url(raw_url)
            if not classified:
                continue
            p_name, canonical_url, norm_handle = classified
            key = canonical_url.lower()
            if key in seen:
                continue
            seen.add(key)
            probes.append(
                SearchCandidate(
                    url=canonical_url,
                    platform=p_name,
                    handle=norm_handle,
                    title="",
                    snippet="",
                    source="direct_probe",
                )
            )
    return probes
