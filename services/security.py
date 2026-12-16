"""Security utilities: upload validation, SSRF-safe URL fetching, and path safety."""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
import time
import uuid
from io import BytesIO
from pathlib import Path
from typing import Iterable, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests
from PIL import Image, UnidentifiedImageError
from werkzeug.datastructures import FileStorage

logger = logging.getLogger(__name__)

_SAFE_ID_RE = re.compile(r"[^a-zA-Z0-9_-]+")
_FORMAT_TO_EXT = {"JPEG": "jpg", "PNG": "png", "WEBP": "webp"}
DEFAULT_MAX_IMAGE_PIXELS = 25_000_000


def verify_response_peer_ip(response) -> None:
    """Reject connections whose resolved peer socket IP is private, loopback, or metadata."""
    raw_sock = getattr(getattr(getattr(response, "raw", None), "_connection", None), "sock", None)
    if raw_sock is None or not hasattr(raw_sock, "getpeername"):
        return
    try:
        peer = raw_sock.getpeername()
        if isinstance(peer, tuple) and peer:
            ip_str = str(peer[0]).split("%")[0]
            if _is_disallowed_ip(ip_str):
                raise SecurityValidationError(
                    "Remote connection resolved to a restricted IP address."
                )
    except SecurityValidationError:
        raise
    except (OSError, ValueError):
        pass


class SecurityValidationError(ValueError):
    """Raised when user input, uploaded files, or external URLs fail security checks."""


def sanitize_identifier(value: str, max_len: int = 40) -> str:
    """Return a filesystem-safe identifier stripped of path traversal characters."""
    cleaned = _SAFE_ID_RE.sub("_", (value or "").strip()).strip("._-")
    if not cleaned:
        return "item"
    return cleaned[:max_len]


def host_matches_domain(host: str, allowed_domains: Iterable[str]) -> bool:
    """Return True if host exactly matches or is a subdomain of an allowed domain."""
    normalized = (host or "").lower().rstrip(".")
    if not normalized:
        return False
    for domain in allowed_domains:
        target = domain.lower().lstrip(".")
        if normalized == target or normalized.endswith(f".{target}"):
            return True
    return False


def _is_disallowed_ip(ip_str: str) -> bool:
    ip_obj = ipaddress.ip_address(ip_str)
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def ensure_public_hostname(hostname: str) -> None:
    """Verify that a hostname does not resolve to private, loopback, or metadata IPs."""
    if not hostname:
        raise SecurityValidationError("URL is missing a hostname.")

    lowered = hostname.lower().strip("[]")
    if lowered in {"localhost", "localhost.localdomain"}:
        raise SecurityValidationError("Localhost URLs are not permitted.")

    # Direct IP literal check
    try:
        if _is_disallowed_ip(lowered):
            raise SecurityValidationError("Private or non-routable IP addresses are not permitted.")
        return
    except ValueError:
        pass

    try:
        addr_info = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise SecurityValidationError(f"Could not resolve hostname '{hostname}'.") from exc

    if not addr_info:
        raise SecurityValidationError(f"Hostname '{hostname}' resolved to no addresses.")

    for entry in addr_info:
        ip_addr = entry[4][0]
        if _is_disallowed_ip(ip_addr):
            raise SecurityValidationError(
                f"Hostname '{hostname}' resolves to a restricted IP address."
            )


def validate_external_url(
    url: str,
    allowed_domains: Optional[Iterable[str]] = None,
    require_https: bool = True,
    check_dns: bool = False,
) -> str:
    """Validate an external URL against scheme, credentials, domain allowlist, and SSRF rules."""
    raw = (url or "").strip()
    parsed = urlparse(raw)
    allowed_schemes = {"https"} if require_https else {"https", "http"}

    if parsed.scheme.lower() not in allowed_schemes:
        raise SecurityValidationError(f"Unsupported URL scheme: '{parsed.scheme}'.")

    if parsed.username or parsed.password:
        raise SecurityValidationError("URLs containing embedded credentials are not permitted.")

    hostname = parsed.hostname or ""
    if not hostname:
        raise SecurityValidationError("URL is missing a valid hostname.")

    if allowed_domains is not None and not host_matches_domain(hostname, allowed_domains):
        raise SecurityValidationError(f"Domain '{hostname}' is not in the allowed host list.")

    if check_dns:
        ensure_public_hostname(hostname)

    return raw


def _verify_and_save_image_bytes(
    raw_bytes: bytes, dest_path: Path, max_pixels: int = DEFAULT_MAX_IMAGE_PIXELS
) -> str:
    """Verify image integrity and pixel bounds with Pillow, stripping EXIF/polyglot payloads."""
    try:
        with Image.open(BytesIO(raw_bytes)) as img:
            if (img.width * img.height) > max_pixels:
                raise SecurityValidationError(
                    f"Image dimensions ({img.width}x{img.height}) exceed maximum allowed pixel limit."
                )
            img.verify()
        with Image.open(BytesIO(raw_bytes)) as img:
            fmt = (img.format or "").upper()
            if fmt not in _FORMAT_TO_EXT:
                raise SecurityValidationError(f"Unsupported image format: '{fmt}'.")
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            if fmt == "JPEG":
                rgb = img.convert("RGB")
                rgb.save(dest_path, format="JPEG", quality=90)
            elif fmt == "PNG":
                img.save(dest_path, format="PNG")
            else:
                img.save(dest_path, format="WEBP")
            return _FORMAT_TO_EXT[fmt]
    except SecurityValidationError:
        raise
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError) as exc:
        raise SecurityValidationError("Uploaded or downloaded file is not a valid image.") from exc


def validate_uploaded_image(
    file_storage: Optional[FileStorage],
    upload_dir: Path,
    allowed_extensions: Iterable[str],
    max_bytes: int,
    max_pixels: int = DEFAULT_MAX_IMAGE_PIXELS,
) -> Tuple[Optional[Path], Optional[str]]:
    """Validate an uploaded image and store it under a random UUID filename.

    Returns (saved_path, filename) or (None, None) when no file was supplied.
    """
    if not file_storage or not file_storage.filename:
        return None, None

    ext = Path(file_storage.filename).suffix.lower().lstrip(".")
    allowed = {e.lower() for e in allowed_extensions}
    if ext not in allowed:
        raise SecurityValidationError(
            f"Unsupported file extension '.{ext}'. Allowed: {', '.join(sorted(allowed))}."
        )

    raw_bytes = file_storage.read(max_bytes + 1)
    if not raw_bytes:
        raise SecurityValidationError("Uploaded image file is empty.")
    if len(raw_bytes) > max_bytes:
        raise SecurityValidationError(
            f"Uploaded image exceeds maximum size of {max_bytes // (1024 * 1024)} MB."
        )

    # Probe image format and dimensions before deciding final safe filename
    temp_probe = BytesIO(raw_bytes)
    try:
        with Image.open(temp_probe) as img:
            if (img.width * img.height) > max_pixels:
                raise SecurityValidationError(
                    f"Image dimensions ({img.width}x{img.height}) exceed maximum allowed pixel limit."
                )
            fmt = (img.format or "").upper()
    except SecurityValidationError:
        raise
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
        raise SecurityValidationError("File content is not a recognized image.") from exc

    safe_ext = _FORMAT_TO_EXT.get(fmt)
    if not safe_ext:
        raise SecurityValidationError(f"Unsupported image content format '{fmt}'.")

    filename = f"{uuid.uuid4().hex}.{safe_ext}"
    dest_path = upload_dir / filename
    _verify_and_save_image_bytes(raw_bytes, dest_path, max_pixels=max_pixels)
    return dest_path, filename


def safe_download_image(
    url: str,
    save_path: Path,
    timeout: int = 12,
    max_bytes: int = 5 * 1024 * 1024,
    allowed_domains: Optional[Iterable[str]] = None,
    session: Optional[requests.Session] = None,
) -> Path:
    """Download an image safely with SSRF checks, redirect validation, and size/type caps."""
    current_url = validate_external_url(
        url, allowed_domains=allowed_domains, require_https=False, check_dns=True
    )
    http = session or requests.Session()
    headers = {"User-Agent": "Mozilla/5.0 (compatible; ImpersonationRiskAuditor/1.0)"}

    response = None
    for _ in range(4):  # At most 3 redirects
        response = http.get(
            current_url,
            timeout=timeout,
            stream=True,
            allow_redirects=False,
            headers=headers,
        )
        if response.is_redirect or response.is_permanent_redirect:
            location = response.headers.get("Location")
            response.close()
            if not location:
                raise SecurityValidationError("Redirect response missing Location header.")
            next_url = urljoin(current_url, location)
            current_url = validate_external_url(
                next_url, allowed_domains=allowed_domains, require_https=False, check_dns=True
            )
            continue
        break
    else:
        raise SecurityValidationError("Too many redirects while fetching image.")

    if response is None:
        raise SecurityValidationError("No HTTP response received.")

    try:
        if session is None:
            verify_response_peer_ip(response)
        if response.status_code != 200:
            raise SecurityValidationError(
                f"Image download failed with HTTP {response.status_code}."
            )

        content_type = (response.headers.get("Content-Type") or "").lower().split(";")[0].strip()
        if content_type and not content_type.startswith("image/"):
            raise SecurityValidationError(
                f"Expected image content-type, received '{content_type}'."
            )

        chunks = []
        total = 0
        for chunk in response.iter_content(chunk_size=16384):
            if not chunk:
                continue
            total += len(chunk)
            if total > max_bytes:
                raise SecurityValidationError("Remote image exceeds maximum allowed download size.")
            chunks.append(chunk)

        raw_bytes = b"".join(chunks)
        if not raw_bytes:
            raise SecurityValidationError("Remote image response body was empty.")
    finally:
        response.close()

    _verify_and_save_image_bytes(raw_bytes, Path(save_path))
    return Path(save_path)


def cleanup_expired_files(directory: Path, max_age_seconds: int) -> int:
    """Delete files older than max_age_seconds inside directory (preserving .gitkeep)."""
    if not directory.exists() or max_age_seconds <= 0:
        return 0
    now = time.time()
    removed = 0
    for entry in directory.iterdir():
        if not entry.is_file() or entry.name == ".gitkeep":
            continue
        try:
            if now - entry.stat().st_mtime > max_age_seconds:
                entry.unlink()
                removed += 1
        except OSError as exc:
            logger.debug("Unable to clean up file %s: %s", entry.name, exc)
    return removed


def redact_secrets(text: str, secrets_list: Iterable[str]) -> str:
    """Mask any known secret values before logging messages."""
    masked = text
    for secret in secrets_list:
        if secret and len(secret) >= 4:
            masked = masked.replace(secret, "***REDACTED***")
    return masked
