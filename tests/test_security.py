"""Tests for upload validation, path safety, and SSRF protections."""

from io import BytesIO
from pathlib import Path

import pytest
from PIL import Image
from werkzeug.datastructures import FileStorage

from services.security import (
    SecurityValidationError,
    host_matches_domain,
    redact_secrets,
    sanitize_identifier,
    validate_external_url,
    validate_uploaded_image,
)


def _make_png_bytes(color=(10, 120, 40)) -> bytes:
    buf = BytesIO()
    Image.new("RGB", (64, 64), color=color).save(buf, format="PNG")
    return buf.getvalue()


def test_sanitize_identifier_strips_traversal():
    assert ".." not in sanitize_identifier("../../etc/passwd")
    assert "/" not in sanitize_identifier("foo/bar\\baz")
    assert sanitize_identifier("   ") == "item"


def test_host_matches_domain_blocks_lookalikes():
    assert host_matches_domain("www.instagram.com", ("instagram.com",))
    assert host_matches_domain("instagram.com", ("instagram.com",))
    assert not host_matches_domain("evilinstagram.com", ("instagram.com",))
    assert not host_matches_domain("instagram.com.attacker.org", ("instagram.com",))


def test_validate_external_url_rejects_ssrf_and_bad_schemes():
    with pytest.raises(SecurityValidationError):
        validate_external_url("javascript:alert(1)", require_https=False)

    with pytest.raises(SecurityValidationError):
        validate_external_url("http://127.0.0.1/admin", require_https=False, check_dns=True)

    with pytest.raises(SecurityValidationError):
        validate_external_url("http://169.254.169.254/latest/meta-data/", require_https=False, check_dns=True)

    with pytest.raises(SecurityValidationError):
        validate_external_url("https://user:pass@instagram.com/jane", allowed_domains=("instagram.com",))


def test_validate_uploaded_image_valid_and_invalid(tmp_path: Path):
    png_bytes = _make_png_bytes()
    valid_fs = FileStorage(stream=BytesIO(png_bytes), filename="../../avatar.png")
    saved_path, filename = validate_uploaded_image(
        valid_fs, tmp_path, {"png", "jpg", "jpeg", "webp"}, 1024 * 1024
    )
    assert saved_path is not None and saved_path.exists()
    assert filename is not None and "/" not in filename and ".." not in filename

    # Reject HTML disguised as .jpg
    fake_fs = FileStorage(stream=BytesIO(b"<script>alert(1)</script>"), filename="evil.jpg")
    with pytest.raises(SecurityValidationError):
        validate_uploaded_image(fake_fs, tmp_path, {"png", "jpg"}, 1024 * 1024)

    # Reject disallowed extension even with valid PNG bytes
    bad_ext = FileStorage(stream=BytesIO(png_bytes), filename="shell.svg")
    with pytest.raises(SecurityValidationError):
        validate_uploaded_image(bad_ext, tmp_path, {"png", "jpg"}, 1024 * 1024)

    # Reject oversized image
    with pytest.raises(SecurityValidationError):
        validate_uploaded_image(
            FileStorage(stream=BytesIO(png_bytes), filename="big.png"),
            tmp_path,
            {"png"},
            max_bytes=10,
        )

    # Reject image exceeding pixel dimension cap (decompression bomb defense)
    with pytest.raises(SecurityValidationError, match="pixel limit"):
        validate_uploaded_image(
            FileStorage(stream=BytesIO(png_bytes), filename="huge_dims.png"),
            tmp_path,
            {"png"},
            max_bytes=1024 * 1024,
            max_pixels=1000,
        )


def test_redact_secrets():
    assert "my_secret_key" not in redact_secrets("Error using key=my_secret_key", ["my_secret_key"])
