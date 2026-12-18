"""Modular profile image comparison: perceptual/crop-resilient ImageMatcher and optional FacialSimilarityMatcher."""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Tuple

import imagehash
import numpy as np
from PIL import Image, ImageOps, UnidentifiedImageError

logger = logging.getLogger(__name__)

try:
    import face_recognition  # type: ignore

    _FACE_RECOGNITION_AVAILABLE = True
except Exception as exc:  # pragma: no cover - environment dependent
    face_recognition = None  # type: ignore
    _FACE_RECOGNITION_AVAILABLE = False
    logger.warning("face_recognition library unavailable (%s); using perceptual fallback only.", exc)


@dataclass
class ImageMatchDetails:
    """Result from non-facial visual comparison (exact, perceptual, crop-resilient, structural)."""

    status: str  # COMPARED | IMAGE_UNAVAILABLE | ERROR
    exact_match: bool
    match_type: str  # exact | perceptual | none | unavailable | error
    perceptual_score: Optional[float]
    crop_resilient_score: Optional[float]
    structural_score: Optional[float]
    overall_image_score: Optional[float]
    is_match: bool
    explanation: str


@dataclass
class FacialSimilarityDetails:
    """Result from the isolated optional facial embedding comparison component."""

    status: str  # COMPARED | NO_FACE_DETECTED | DISABLED | UNAVAILABLE | IMAGE_UNAVAILABLE | ERROR
    available: bool
    within_tolerance: Optional[bool]
    distance: Optional[float]
    similarity_pct: Optional[float]
    explanation: str


@dataclass
class ImageComparisonResult:
    """Combined visual comparison result compatible with existing callers and scoring."""

    status: str  # COMPARED | NO_FACE_DETECTED | IMAGE_UNAVAILABLE | ERROR
    face_available: bool
    face_match: Optional[bool]
    face_distance: Optional[float]
    face_similarity_pct: Optional[float]
    perceptual_similarity_pct: Optional[float]
    structural_similarity_pct: Optional[float]
    combined_visual_pct: Optional[float]
    explanation: str
    exact_match: bool = False
    image_match_type: str = "unavailable"
    crop_resilient_pct: Optional[float] = None
    image_match: bool = False
    facial_status: str = "UNAVAILABLE"


def is_face_recognition_available() -> bool:
    """Return True if the face_recognition backend imported successfully."""
    return _FACE_RECOGNITION_AVAILABLE


def distance_to_similarity_pct(distance: float) -> float:
    """Convert dlib face embedding distance (0.0=identical, 0.6=50%, >=1.2=0%) to a 0-100% score."""
    clamped = max(0.0, min(1.2, float(distance)))
    return round((1.0 - (clamped / 1.2)) * 100.0, 1)


def _center_crop(img: Image.Image, ratio: float) -> Image.Image:
    w, h = img.size
    cw, ch = max(8, int(w * ratio)), max(8, int(h * ratio))
    left = max(0, (w - cw) // 2)
    top = max(0, (h - ch) // 2)
    return img.crop((left, top, left + cw, top + ch))


def _hash_similarity(img1: Image.Image, img2: Image.Image) -> float:
    phash_sim = max(0.0, 1.0 - (float(imagehash.phash(img1) - imagehash.phash(img2)) / 64.0))
    dhash_sim = max(0.0, 1.0 - (float(imagehash.dhash(img1) - imagehash.dhash(img2)) / 64.0))
    ahash_sim = max(0.0, 1.0 - (float(imagehash.average_hash(img1) - imagehash.average_hash(img2)) / 64.0))
    return float(round(((0.45 * phash_sim) + (0.35 * dhash_sim) + (0.20 * ahash_sim)) * 100.0, 1))


def _structural_similarity(img1: Image.Image, img2: Image.Image) -> float:
    arr1 = np.asarray(img1.convert("L").resize((64, 64)), dtype=np.float32)
    arr2 = np.asarray(img2.convert("L").resize((64, 64)), dtype=np.float32)
    mean1, mean2 = float(arr1.mean()), float(arr2.mean())
    var1, var2 = float(arr1.var()), float(arr2.var())
    cov = float(((arr1 - mean1) * (arr2 - mean2)).mean())
    c1 = (0.01 * 255) ** 2
    c2 = (0.03 * 255) ** 2
    denom = (mean1**2 + mean2**2 + c1) * (var1 + var2 + c2)
    ssim = ((2 * mean1 * mean2 + c1) * (2 * cov + c2)) / denom if denom > 0 else 0.0
    return float(round(max(0.0, min(1.0, float(ssim))) * 100.0, 1))


def _normalized_pixel_digest(img: Image.Image) -> str:
    rgb = img.convert("RGB")
    return hashlib.sha256(rgb.tobytes() + f"{rgb.size}".encode("ascii")).hexdigest()


class ImageMatcher:
    """Compares profile images using exact hashes, perceptual hashes, and crop-resilient views."""

    def __init__(self, threshold: float = 70.0, strategy: str = "fuzzy") -> None:
        self.threshold = max(0.0, min(100.0, float(threshold)))
        self.strategy = strategy if strategy in {"exact", "fuzzy"} else "fuzzy"

    def compare(
        self, image1_path: Optional[str | Path], image2_path: Optional[str | Path]
    ) -> ImageMatchDetails:
        if not image1_path or not image2_path:
            return ImageMatchDetails(
                status="IMAGE_UNAVAILABLE",
                exact_match=False,
                match_type="unavailable",
                perceptual_score=None,
                crop_resilient_score=None,
                structural_score=None,
                overall_image_score=None,
                is_match=False,
                explanation="Reference or candidate image was not available.",
            )

        p1, p2 = Path(image1_path), Path(image2_path)
        if not p1.exists() or not p2.exists():
            return ImageMatchDetails(
                status="IMAGE_UNAVAILABLE",
                exact_match=False,
                match_type="unavailable",
                perceptual_score=None,
                crop_resilient_score=None,
                structural_score=None,
                overall_image_score=None,
                is_match=False,
                explanation="One or both image files could not be read from disk.",
            )

        try:
            raw_exact = hashlib.sha256(p1.read_bytes()).hexdigest() == hashlib.sha256(p2.read_bytes()).hexdigest()
            with Image.open(p1) as im1, Image.open(p2) as im2:
                rgb1 = im1.convert("RGB")
                rgb2 = im2.convert("RGB")
                pixel_exact = raw_exact or (_normalized_pixel_digest(rgb1) == _normalized_pixel_digest(rgb2))

                full_perceptual = _hash_similarity(rgb1, rgb2)
                full_structural = _structural_similarity(rgb1, rgb2)

                # Evaluate center-cropped and mirrored views to tolerate crops, borders, resizing, or flips
                flipped2 = ImageOps.mirror(rgb2)
                crop_pairs = [
                    (rgb1, rgb2),
                    (rgb1, flipped2),
                    (rgb1, _center_crop(rgb2, 0.80)),
                    (_center_crop(rgb1, 0.80), rgb2),
                    (rgb1, _center_crop(rgb2, 0.65)),
                    (_center_crop(rgb1, 0.65), rgb2),
                ]
                crop_scores = [
                    (0.65 * _hash_similarity(a, b)) + (0.35 * _structural_similarity(a, b))
                    for a, b in crop_pairs
                ]
                full_blended = float(crop_scores[0])
                crop_resilient = float(round(float(max(crop_scores)), 1))
        except (UnidentifiedImageError, OSError) as exc:
            logger.warning("ImageMatcher failed to decode image: %s", exc)
            return ImageMatchDetails(
                status="ERROR",
                exact_match=False,
                match_type="error",
                perceptual_score=None,
                crop_resilient_score=None,
                structural_score=None,
                overall_image_score=None,
                is_match=False,
                explanation="Image file could not be decoded.",
            )

        exact_match = bool(pixel_exact or (full_perceptual >= 99.0 and full_structural >= 98.0))
        if exact_match:
            overall = 100.0
            match_type = "exact"
            is_match = True
            explanation = "Exact or near-identical image match (hash and structure match)."
        elif self.strategy == "exact":
            overall = float(round(float(full_blended), 1))
            match_type = "none"
            is_match = False
            explanation = (
                f"Exact image match not found (full similarity {overall}%, "
                f"perceptual {full_perceptual}%)."
            )
        else:
            overall = float(crop_resilient)
            is_match = bool(overall >= self.threshold)
            match_type = "perceptual" if is_match else "none"
            if is_match:
                explanation = (
                    f"Visually similar image detected (perceptual {full_perceptual}%, "
                    f"crop/resize-resilient {crop_resilient}% >= {self.threshold}%)."
                )
            else:
                explanation = (
                    f"Low visual image similarity (perceptual {full_perceptual}%, "
                    f"crop/resize-resilient {crop_resilient}% < {self.threshold}%)."
                )

        return ImageMatchDetails(
            status="COMPARED",
            exact_match=exact_match,
            match_type=match_type,
            perceptual_score=full_perceptual,
            crop_resilient_score=crop_resilient,
            structural_score=full_structural,
            overall_image_score=overall,
            is_match=is_match,
            explanation=explanation,
        )


class FacialSimilarityMatcher:
    """Isolated optional facial similarity analyzer; never claims definitive identity."""

    def __init__(self, tolerance: float = 0.6, enabled: bool = True) -> None:
        self.tolerance = max(0.1, min(1.2, float(tolerance)))
        self.enabled = bool(enabled)

    def compare(
        self, image1_path: Optional[str | Path], image2_path: Optional[str | Path]
    ) -> FacialSimilarityDetails:
        if not self.enabled:
            return FacialSimilarityDetails(
                status="DISABLED",
                available=_FACE_RECOGNITION_AVAILABLE,
                within_tolerance=None,
                distance=None,
                similarity_pct=None,
                explanation="Facial similarity analysis is disabled.",
            )

        if not _FACE_RECOGNITION_AVAILABLE:
            return FacialSimilarityDetails(
                status="UNAVAILABLE",
                available=False,
                within_tolerance=None,
                distance=None,
                similarity_pct=None,
                explanation="Facial embedding backend is not available.",
            )

        if not image1_path or not image2_path:
            return FacialSimilarityDetails(
                status="IMAGE_UNAVAILABLE",
                available=True,
                within_tolerance=None,
                distance=None,
                similarity_pct=None,
                explanation="Both images are required for facial similarity comparison.",
            )

        p1, p2 = Path(image1_path), Path(image2_path)
        if not p1.exists() or not p2.exists():
            return FacialSimilarityDetails(
                status="IMAGE_UNAVAILABLE",
                available=True,
                within_tolerance=None,
                distance=None,
                similarity_pct=None,
                explanation="Image file missing on disk for facial comparison.",
            )

        try:
            arr1 = face_recognition.load_image_file(str(p1))
            arr2 = face_recognition.load_image_file(str(p2))
            enc1 = face_recognition.face_encodings(arr1)
            if not enc1:
                locs1 = face_recognition.face_locations(arr1, number_of_times_to_upsample=2)
                if locs1:
                    enc1 = face_recognition.face_encodings(arr1, known_face_locations=locs1)
            enc2 = face_recognition.face_encodings(arr2)
            if not enc2:
                locs2 = face_recognition.face_locations(arr2, number_of_times_to_upsample=2)
                if locs2:
                    enc2 = face_recognition.face_encodings(arr2, known_face_locations=locs2)
        except Exception as exc:
            logger.warning("Facial encoder error: %s", exc)
            return FacialSimilarityDetails(
                status="ERROR",
                available=True,
                within_tolerance=None,
                distance=None,
                similarity_pct=None,
                explanation="Facial feature extraction failed.",
            )

        if not enc1 or not enc2:
            return FacialSimilarityDetails(
                status="NO_FACE_DETECTED",
                available=True,
                within_tolerance=None,
                distance=None,
                similarity_pct=None,
                explanation="No detectable face in one or both images (e.g. logo, graphic, or obscured face).",
            )

        best_distance = float(
            min(
                float(face_recognition.face_distance([e1], e2)[0])
                for e1 in enc1
                for e2 in enc2
            )
        )
        within = bool(best_distance < self.tolerance)
        sim_pct = float(distance_to_similarity_pct(best_distance))
        if within:
            explanation = (
                f"Facial similarity indicator: within tolerance (distance {best_distance:.3f} < "
                f"{self.tolerance}, {sim_pct}%). Visual similarity alone does not prove same identity."
            )
        else:
            explanation = (
                f"Facial similarity indicator: different faces (distance {best_distance:.3f} >= "
                f"{self.tolerance}, {sim_pct}%)."
            )
        return FacialSimilarityDetails(
            status="COMPARED",
            available=True,
            within_tolerance=within,
            distance=best_distance,
            similarity_pct=sim_pct,
            explanation=explanation,
        )


def compare_profile_images(
    image1_path: Optional[str | Path],
    image2_path: Optional[str | Path],
    tolerance: float = 0.6,
    image_threshold: float = 70.0,
    enable_facial: bool = True,
    strategy: str = "fuzzy",
) -> ImageComparisonResult:
    """Compare two images using ImageMatcher and optional FacialSimilarityMatcher."""
    img_details = ImageMatcher(threshold=image_threshold, strategy=strategy).compare(
        image1_path, image2_path
    )
    if img_details.status != "COMPARED":
        return ImageComparisonResult(
            status=img_details.status,
            face_available=_FACE_RECOGNITION_AVAILABLE,
            face_match=None,
            face_distance=None,
            face_similarity_pct=None,
            perceptual_similarity_pct=None,
            structural_similarity_pct=None,
            combined_visual_pct=None,
            explanation=img_details.explanation,
            exact_match=False,
            image_match_type=img_details.match_type,
            crop_resilient_pct=None,
            image_match=False,
            facial_status="IMAGE_UNAVAILABLE",
        )

    face_details = FacialSimilarityMatcher(tolerance=tolerance, enabled=enable_facial).compare(
        image1_path, image2_path
    )

    non_face_score = img_details.overall_image_score or 0.0
    if face_details.status == "COMPARED" and face_details.similarity_pct is not None:
        if face_details.within_tolerance:
            combined_pct = round((0.65 * face_details.similarity_pct) + (0.35 * non_face_score), 1)
        else:
            # Confirmed different face should pull visual match downward rather than inflate via background
            combined_pct = round(max(0.0, (1.0 - min(1.0, face_details.distance or 1.0)) * 40.0), 1)
        top_status = "COMPARED"
        explanation = f"{img_details.explanation} {face_details.explanation}"
    else:
        combined_pct = non_face_score
        top_status = (
            "NO_FACE_DETECTED" if face_details.status == "NO_FACE_DETECTED" else "COMPARED"
        )
        explanation = f"{img_details.explanation} {face_details.explanation}".strip()

    return ImageComparisonResult(
        status=top_status,
        face_available=bool(face_details.available),
        face_match=(
            bool(face_details.within_tolerance)
            if face_details.within_tolerance is not None
            else None
        ),
        face_distance=(
            float(face_details.distance) if face_details.distance is not None else None
        ),
        face_similarity_pct=(
            float(face_details.similarity_pct)
            if face_details.similarity_pct is not None
            else None
        ),
        perceptual_similarity_pct=(
            float(img_details.perceptual_score)
            if img_details.perceptual_score is not None
            else None
        ),
        structural_similarity_pct=(
            float(img_details.structural_score)
            if img_details.structural_score is not None
            else None
        ),
        combined_visual_pct=float(combined_pct) if combined_pct is not None else None,
        explanation=explanation,
        exact_match=bool(img_details.exact_match),
        image_match_type=img_details.match_type,
        crop_resilient_pct=(
            float(img_details.crop_resilient_score)
            if img_details.crop_resilient_score is not None
            else None
        ),
        image_match=bool(img_details.is_match),
        facial_status=face_details.status,
    )


def compare_faces(
    image1_path: str | Path,
    image2_path: str | Path,
    tolerance: float = 0.6,
) -> Tuple[Optional[bool], Optional[float]]:
    """Backwards-compatible wrapper returning (is_match, face_distance)."""
    result = compare_profile_images(image1_path, image2_path, tolerance=tolerance)
    return result.face_match, result.face_distance
