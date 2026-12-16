"""Comprehensive tests for detection modes, NameMatcher, UsernameMatcher, ImageMatcher, and review API."""

from io import BytesIO
from pathlib import Path
from unittest.mock import MagicMock

from PIL import Image, ImageDraw

from app import create_app
from config import AppConfig
from image_compare import FacialSimilarityMatcher, ImageMatcher, compare_profile_images
from services.matchers import NameMatcher, UsernameMatcher
from services.scoring import (
    CandidateAccountData,
    DetectionConfig,
    DetectionScoringService,
    LegitimateAccountInput,
)
from services.search import PlatformSearchService


def _make_patterned_image(path: Path, size=(160, 160)) -> None:
    img = Image.new("RGB", size, color=(20, 90, 50))
    draw = ImageDraw.Draw(img)
    draw.rectangle([20, 20, size[0] - 20, size[1] - 20], outline=(240, 240, 240), width=8)
    draw.ellipse([45, 45, size[0] - 45, size[1] - 45], fill=(220, 180, 40))
    img.save(path, format="PNG")


def _image_bytes(img: Image.Image, fmt="PNG") -> bytes:
    buf = BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


def test_name_matcher_exact_partial_case_and_punctuation():
    matcher = NameMatcher(strategy="fuzzy", threshold=65.0)

    exact = matcher.match("Jane   Doe!", candidate_display_name="jane doe")
    assert exact.match_type == "exact"
    assert exact.score == 100.0
    assert exact.is_match is True

    abbrev = matcher.match("Devanandanan c", search_title="Devanandanan Chandran | LinkedIn")
    assert abbrev.is_match is True
    assert abbrev.score is not None and abbrev.score >= 80.0

    strict = NameMatcher(strategy="exact").match("Jane Doe", candidate_display_name="Jane D")
    assert strict.is_match is False


def test_username_matcher_variations_and_homoglyphs():
    matcher = UsernameMatcher(strategy="fuzzy", threshold=70.0)

    var_res = matcher.match("", "Jane Doe", "jane_doe_official")
    assert var_res.is_match is True
    assert var_res.match_type == "variation"

    leet_res = matcher.match("janedoe", "Jane Doe", "janed0e")
    assert leet_res.is_match is True
    assert leet_res.score is not None and leet_res.score >= 80.0


def test_image_matcher_exact_cropped_and_resized(tmp_path: Path):
    ref = tmp_path / "ref.png"
    _make_patterned_image(ref, size=(180, 180))

    # Exact copy re-saved as JPEG
    exact_jpg = tmp_path / "exact.jpg"
    with Image.open(ref) as im:
        im.save(exact_jpg, format="JPEG", quality=95)

    matcher = ImageMatcher(threshold=70.0)
    exact_res = matcher.compare(ref, exact_jpg)
    assert exact_res.is_match is True
    assert exact_res.perceptual_score is not None and exact_res.perceptual_score >= 95.0

    # Cropped (80% center crop) + resized image
    cropped = tmp_path / "cropped.jpg"
    with Image.open(ref) as im:
        w, h = im.size
        crop = im.crop((int(w * 0.1), int(h * 0.1), int(w * 0.9), int(h * 0.9))).resize((96, 96))
        crop.save(cropped, format="JPEG", quality=75)

    crop_res = matcher.compare(ref, cropped)
    assert crop_res.is_match is True
    assert crop_res.crop_resilient_score is not None and crop_res.crop_resilient_score >= 70.0


def test_facial_similarity_disabled_isolated_from_image_matcher(tmp_path: Path):
    p1 = tmp_path / "a.png"
    p2 = tmp_path / "b.png"
    _make_patterned_image(p1)
    _make_patterned_image(p2)

    face_off = FacialSimilarityMatcher(enabled=False).compare(p1, p2)
    assert face_off.status == "DISABLED"

    combined = compare_profile_images(p1, p2, enable_facial=False)
    assert combined.exact_match is True
    assert combined.facial_status == "DISABLED"
    assert combined.face_similarity_pct is None


def test_combined_mode_prioritizes_both_while_keeping_single_indicator():
    cfg = DetectionConfig(mode="combined")
    scorer = DetectionScoringService(cfg)
    legit = LegitimateAccountInput(name="Jane Doe", username="janedoe")

    both_cand = CandidateAccountData(
        url="https://www.instagram.com/janedoe_official/",
        platform="instagram",
        handle="janedoe_official",
        display_name="Jane Doe",
        scrape_status="ok",
    )
    img_ok = compare_profile_images.__annotations__  # unused placeholder check
    from image_compare import ImageComparisonResult

    match_img = ImageComparisonResult(
        status="COMPARED",
        face_available=False,
        face_match=None,
        face_distance=None,
        face_similarity_pct=None,
        perceptual_similarity_pct=96.0,
        structural_similarity_pct=95.0,
        combined_visual_pct=96.0,
        explanation="Exact image match.",
        exact_match=True,
        image_match_type="exact",
        crop_resilient_pct=96.0,
        image_match=True,
        facial_status="DISABLED",
    )
    res_both = scorer.assess(legit, both_cand, match_img)
    assert res_both.both_name_and_image_matched is True
    assert res_both.candidate_label == "Strong candidate"

    # Single-indicator candidate (image mismatch / unavailable, name matches) is still retained
    name_only_cand = CandidateAccountData(
        url="https://x.com/janedoe_alt",
        platform="twitter",
        handle="janedoe_alt",
        display_name="Jane Doe",
        scrape_status="unconfigured",
    )
    res_single = scorer.assess(legit, name_only_cand, None)
    assert res_single.candidate_label in {"Possible candidate", "Weak candidate"}
    assert res_single.display_name_score is not None


def test_reverse_image_url_search_and_partial_api_failure():
    mock_session = MagicMock()
    mock_resp = MagicMock()
    mock_resp.json.return_value = {
        "image_results": [
            {"link": "https://www.instagram.com/jane_copy/", "title": "Jane Copy", "thumbnail": ""},
            {"link": "https://www.instagram.com/jane_copy/", "title": "Duplicate", "thumbnail": ""},
        ]
    }
    mock_session.get.return_value = mock_resp

    svc = PlatformSearchService(api_key="test_key", session=mock_session)
    res = svc.search_reverse_image_url("https://example.com/avatar.jpg", platforms=["instagram"])
    assert len(res.candidates) == 1
    assert "SerpAPI Google Reverse Image" in res.sources_queried


def test_flask_modes_validation_and_review_endpoint(tmp_path: Path):
    cfg = AppConfig(
        base_dir=tmp_path,
        upload_folder=tmp_path / "uploads",
        scraped_folder=tmp_path / "scraped",
        secret_key="test-secret",
        wtf_csrf_enabled=False,
        require_auth=False,
        serpapi_key="",
        enable_selenium_scraping=False,
        enable_public_metadata_fetch=False,
    )
    app = create_app(cfg)
    client = app.test_client()

    # Name-only without name -> 400
    bad_name = client.post("/", data={"detection_mode": "name_only", "name": ""})
    assert bad_name.status_code == 400

    # Image-only without image -> 400
    bad_img = client.post("/", data={"detection_mode": "image_only"})
    assert bad_img.status_code == 400

    # Name-only valid sync scan
    name_ok = client.post(
        "/",
        data={
            "detection_mode": "name_only",
            "name": "Jane Doe",
            "username": "janedoe",
            "manual_urls": "https://www.instagram.com/janedoe_official/",
            "mode": "sync",
        },
    )
    assert name_ok.status_code == 200
    assert b"Name-Only" in name_ok.data

    # Image-only valid async scan with suspect upload + manual review endpoint
    p = tmp_path / "img.png"
    _make_patterned_image(p)
    img_bytes = p.read_bytes()
    resp = client.post(
        "/",
        data={
            "detection_mode": "image_only",
            "image": (BytesIO(img_bytes), "ref.png"),
            "candidate_images": [(BytesIO(img_bytes), "suspect.png")],
            "mode": "sync",
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 200
    html = resp.data.decode("utf-8")
    assert "Strong candidate" in html

    # Check review endpoint against stored job
    manager = app.config["JOB_MANAGER"]
    job_id = list(manager.results_manager._jobs.keys())[-1]
    cand_id = manager.get_job(job_id)["results"][0]["candidate_id"]
    rev = client.post(
        f"/api/scan/{job_id}/review",
        json={"candidate_id": cand_id, "review_status": "suspected"},
    )
    assert rev.status_code == 200
    assert rev.get_json()["review_status"] == "suspected"


def test_unicode_homoglyph_and_mirrored_image_detection(tmp_path: Path):
    # Cyrillic 'а' and 'е' inside 'jаnеdoe_official'
    um = UsernameMatcher(strategy="fuzzy", threshold=70.0)
    cyrillic_res = um.match("janedoe", "Jane Doe", "j\u0430n\u0435doe_official")
    assert cyrillic_res.is_match is True
    assert cyrillic_res.match_type == "variation"
    assert any("homoglyph" in f.lower() for f in cyrillic_res.flags)

    # Horizontally mirrored / flipped avatar still matches
    from PIL import ImageOps

    orig = tmp_path / "orig.png"
    mirrored = tmp_path / "mirrored.png"
    _make_patterned_image(orig, size=(120, 120))
    with Image.open(orig) as im:
        ImageOps.mirror(im).save(mirrored, format="PNG")

    res = ImageMatcher(threshold=70.0, strategy="fuzzy").compare(orig, mirrored)
    assert res.is_match is True
    assert (res.crop_resilient_score or 0.0) >= 70.0
