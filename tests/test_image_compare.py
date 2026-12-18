"""Tests for image comparison (face availability, perceptual fallback, and edge cases)."""

from pathlib import Path

from PIL import Image, ImageDraw

from image_compare import (
    compare_faces,
    compare_profile_images,
    distance_to_similarity_pct,
)


def _create_logo_image(path: Path, bg=(30, 120, 60), fg=(255, 255, 255)) -> None:
    img = Image.new("RGB", (128, 128), color=bg)
    draw = ImageDraw.Draw(img)
    draw.rectangle([24, 24, 104, 104], outline=fg, width=6)
    draw.ellipse([44, 44, 84, 84], fill=fg)
    img.save(path, format="PNG")


def test_distance_to_similarity_pct():
    assert distance_to_similarity_pct(0.0) == 100.0
    assert distance_to_similarity_pct(0.6) == 50.0
    assert distance_to_similarity_pct(1.5) == 0.0


def test_compare_profile_images_identical_non_face_logos(tmp_path: Path):
    p1 = tmp_path / "logo1.png"
    p2 = tmp_path / "logo2.png"
    _create_logo_image(p1)
    _create_logo_image(p2)

    result = compare_profile_images(p1, p2)
    assert result.status in {"NO_FACE_DETECTED", "COMPARED"}
    assert result.perceptual_similarity_pct is not None
    assert result.perceptual_similarity_pct >= 95.0
    assert result.combined_visual_pct is not None and result.combined_visual_pct >= 95.0


def test_compare_profile_images_missing_file(tmp_path: Path):
    p1 = tmp_path / "exists.png"
    _create_logo_image(p1)
    result = compare_profile_images(p1, tmp_path / "missing.png")
    assert result.status == "IMAGE_UNAVAILABLE"
    assert result.face_match is None
    assert compare_faces(p1, tmp_path / "missing.png") == (None, None)


def test_compare_profile_images_and_json_safe_numpy_types(tmp_path: Path):
    import json
    import numpy as np
    from services.results_manager import json_safe

    p1 = tmp_path / "a.png"
    p2 = tmp_path / "b.png"
    _create_logo_image(p1)
    _create_logo_image(p2, bg=(35, 125, 65))

    result = compare_profile_images(p1, p2)
    payload = json_safe(
        {
            "exact_match": result.exact_match,
            "image_match": result.image_match,
            "np_bool": np.bool_(True),
            "np_float": np.float64(88.5),
            "np_int": np.int64(3),
        }
    )
    assert type(payload["exact_match"]) is bool
    assert type(payload["image_match"]) is bool
    assert type(payload["np_bool"]) is bool
    assert type(payload["np_float"]) is float
    assert type(payload["np_int"]) is int
    json.dumps(payload)
