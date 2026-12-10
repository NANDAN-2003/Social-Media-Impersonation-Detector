"""DetectionScoringService combining NameMatcher, UsernameMatcher, ImageMatcher, and FacialSimilarityMatcher."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from rapidfuzz import fuzz

from image_compare import ImageComparisonResult
from services.matchers import (
    NameMatcher,
    NameMatchResult,
    UsernameMatcher,
    UsernameMatchResult,
)


@dataclass
class DetectionConfig:
    """User-configurable detection mode, matching strategy, thresholds, and weights."""

    mode: str = "combined"  # name_only | image_only | combined | username_only | advanced
    strategy: str = "fuzzy"  # fuzzy | exact
    name_threshold: float = 65.0
    username_threshold: float = 70.0
    image_threshold: float = 70.0
    face_tolerance: float = 0.6
    enable_facial_similarity: bool = True
    weight_name: float = 25.0
    weight_username: float = 25.0
    weight_image: float = 35.0
    weight_facial: float = 15.0
    weight_bio: float = 10.0
    platforms: List[str] = field(
        default_factory=lambda: ["instagram", "facebook", "twitter", "linkedin"]
    )
    use_name: bool = True
    use_username: bool = True
    use_image: bool = True


@dataclass
class LegitimateAccountInput:
    """Reference information supplied by the user for the legitimate account."""

    name: str = ""
    username: str = ""
    bio: str = ""
    image_path: Optional[str] = None
    image_url: str = ""


@dataclass
class CandidateAccountData:
    """Collected metadata and media for a candidate social media account."""

    url: str
    platform: str
    handle: str = ""
    display_name: str = ""
    bio_text: str = ""
    search_title: str = ""
    search_snippet: str = ""
    source: str = "serpapi"
    scrape_status: str = "not_run"
    scrape_error: str = ""
    scraped_image_path: Optional[str] = None
    scraped_image_b64: Optional[str] = None


@dataclass
class RiskAssessment:
    """Explained multi-signal assessment separating name, username, image, and facial indicators."""

    risk_level: str  # High Risk | Medium Risk | Low Risk | Inconclusive
    risk_score: Optional[float]  # 0-100 composite indicator, or None when inconclusive
    confidence: str  # High | Moderate | Limited
    candidate_label: str = "No significant match"  # Strong candidate | Possible candidate | Weak candidate | No significant match
    detection_method: str = "Combined"
    username_score: Optional[float] = None
    username_indicator: str = "unavailable"
    display_name_score: Optional[float] = None
    name_match_type: str = "unavailable"
    bio_score: Optional[float] = None
    visual_score: Optional[float] = None
    image_match_score: Optional[float] = None
    image_match_type: str = "unavailable"
    facial_similarity_score: Optional[float] = None
    available_signals: List[str] = field(default_factory=list)
    unavailable_signals: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    cautions: List[str] = field(default_factory=list)
    is_exact_own_handle: bool = False
    both_name_and_image_matched: bool = False


def compute_username_similarity(
    legit_username: str, legit_name: str, candidate_handle: str
) -> Tuple[Optional[float], List[str], bool]:
    """Backwards-compatible helper delegating to UsernameMatcher."""
    res = UsernameMatcher().match(legit_username, legit_name, candidate_handle)
    notes = list(res.flags)
    if res.explanation:
        notes.append(res.explanation)
    return res.score, notes, res.is_exact_own_handle


def compute_display_name_similarity(
    legit_name: str, candidate_display_name: str, search_title: str
) -> Tuple[Optional[float], List[str]]:
    """Backwards-compatible helper delegating to NameMatcher."""
    res = NameMatcher().match(legit_name, candidate_display_name, search_title)
    notes = [res.explanation] if res.score is not None and res.is_match else []
    return res.score, notes


def compute_bio_similarity(
    legit_bio: str, candidate_bio: str, search_snippet: str
) -> Tuple[Optional[float], List[str]]:
    """Compare legitimate bio/keywords against candidate bio or search snippet."""
    ref = (legit_bio or "").strip().lower()
    if not ref:
        return None, []

    cand_text = (candidate_bio or "").strip()
    source_label = "scraped bio"
    if not cand_text and search_snippet:
        cand_text = search_snippet.strip()
        source_label = "search snippet"

    if not cand_text:
        return None, []

    token_score = float(fuzz.token_set_ratio(ref, cand_text.lower()))
    partial_score = float(fuzz.partial_ratio(ref, cand_text.lower()))
    score = round(max(token_score, 0.7 * partial_score), 1)
    notes: List[str] = []
    if score >= 70:
        notes.append(f"Bio/description keywords overlap strongly ({score}%) via {source_label}.")
    elif score >= 45:
        notes.append(f"Moderate bio/description keyword overlap ({score}%) via {source_label}.")
    return score, notes


def _map_candidate_label(
    risk_level: str,
    risk_score: Optional[float],
    name_res: Optional[NameMatchResult],
    user_res: Optional[UsernameMatchResult],
    image_result: Optional[ImageComparisonResult],
    mode: str,
) -> str:
    """Map indicator outcomes to Strong / Possible / Weak / No significant match."""
    if risk_level == "High Risk":
        return "Strong candidate"
    if risk_level == "Medium Risk":
        return "Possible candidate"
    if risk_level == "Inconclusive":
        # Close unverified name/handle hits are surfaced as Possible or Weak candidates
        if (user_res and user_res.score is not None and user_res.score >= 85) or (
            name_res and name_res.score is not None and name_res.score >= 90
        ):
            return "Possible candidate"
        return "Weak candidate"

    # Low Risk
    if mode == "image_only" and image_result:
        if image_result.exact_match or image_result.image_match:
            return "Strong candidate"
    if (name_res and name_res.is_match) or (user_res and user_res.is_match):
        return "Weak candidate"
    if risk_score is not None and risk_score >= 35:
        return "Weak candidate"
    return "No significant match"


class DetectionScoringService:
    """Evaluates candidates across configurable modes, thresholds, and indicator weights."""

    def __init__(self, config: Optional[DetectionConfig] = None) -> None:
        self.config = config or DetectionConfig()
        self.name_matcher = NameMatcher(
            strategy=self.config.strategy,
            threshold=self.config.name_threshold,
        )
        self.username_matcher = UsernameMatcher(
            strategy=self.config.strategy,
            threshold=self.config.username_threshold,
        )

    def _mode_label(self) -> str:
        mapping = {
            "name_only": "Name-Only",
            "image_only": "Image-Only",
            "combined": "Name + Image",
            "username_only": "Username-Only",
            "advanced": "Advanced Custom",
        }
        return mapping.get(self.config.mode, "Combined")

    def assess(
        self,
        legit: LegitimateAccountInput,
        candidate: CandidateAccountData,
        image_result: Optional[ImageComparisonResult],
    ) -> RiskAssessment:
        cfg = self.config
        available: List[str] = []
        unavailable: List[str] = []
        reasons: List[str] = []
        cautions: List[str] = []

        use_name = cfg.mode in {"name_only", "combined", "advanced"} and cfg.use_name and bool(legit.name.strip())
        use_username = cfg.mode in {"name_only", "combined", "username_only", "advanced"} and cfg.use_username and bool(
            legit.username.strip() or legit.name.strip()
        )
        use_image = cfg.mode in {"image_only", "combined", "advanced"} and cfg.use_image and (
            bool(legit.image_path or legit.image_url) or image_result is not None
        )

        # 1. NameMatcher
        name_res: Optional[NameMatchResult] = None
        display_score: Optional[float] = None
        name_match_type = "unavailable"
        if use_name:
            name_res = self.name_matcher.match(
                legit.name, candidate.display_name, candidate.search_title
            )
            display_score = name_res.score
            name_match_type = name_res.match_type
            if display_score is not None:
                available.append("name")
                reasons.append(name_res.explanation)
            else:
                unavailable.append("name")
        elif legit.name.strip() and cfg.mode != "image_only":
            unavailable.append("name")

        # 2. UsernameMatcher
        user_res: Optional[UsernameMatchResult] = None
        username_score: Optional[float] = None
        username_indicator = "unavailable"
        exact_own = False
        if use_username:
            user_res = self.username_matcher.match(
                legit.username, legit.name, candidate.handle
            )
            username_score = user_res.score
            username_indicator = user_res.match_type
            exact_own = user_res.is_exact_own_handle
            if username_score is not None:
                available.append("username")
                reasons.extend(user_res.flags)
                if user_res.explanation:
                    reasons.append(user_res.explanation)
            else:
                unavailable.append("username")

        # 3. Bio / Snippet overlap
        bio_score, bio_notes = compute_bio_similarity(
            legit.bio, candidate.bio_text, candidate.search_snippet
        )
        if bio_score is not None:
            available.append("bio")
            reasons.extend(bio_notes)
        elif legit.bio.strip():
            unavailable.append("bio")

        # 4. Separate ImageMatcher & FacialSimilarityMatcher indicators
        image_match_score: Optional[float] = None
        image_match_type = "unavailable"
        facial_score: Optional[float] = None
        visual_score: Optional[float] = None

        if use_image and image_result and image_result.status not in {"IMAGE_UNAVAILABLE", "ERROR"}:
            # Perceptual / exact image score
            image_match_score = (
                100.0
                if image_result.exact_match
                else (
                    image_result.crop_resilient_pct
                    if image_result.crop_resilient_pct is not None
                    else image_result.perceptual_similarity_pct
                )
            )
            image_match_type = image_result.image_match_type
            if image_match_score is not None:
                available.append("image")

            if image_result.face_similarity_pct is not None:
                facial_score = image_result.face_similarity_pct
                available.append("facial")

            visual_score = image_result.combined_visual_pct
            reasons.append(image_result.explanation)
        elif use_image or candidate.scrape_status in {"auth_required", "blocked"}:
            unavailable.append("image")
            if candidate.scrape_status in {"auth_required", "blocked"}:
                cautions.append(
                    f"Live profile retrieval was blocked by {candidate.platform.title()} login/anti-bot controls."
                )
            elif candidate.scrape_status == "unconfigured":
                cautions.append(
                    f"Live {candidate.platform.title()} scraping is unconfigured; assessment uses discovery metadata only."
                )
            elif candidate.scrape_status == "unsupported":
                cautions.append(
                    f"Direct automated retrieval is not enabled for {candidate.platform.title()}."
                )
            elif candidate.scrape_status == "error" and candidate.scrape_error:
                cautions.append(f"Profile fetch error: {candidate.scrape_error}")

        # Handle insufficient evidence case cleanly
        strong_non_visual = len([s for s in available if s in {"username", "name", "bio"}])
        if (
            image_match_score is None
            and facial_score is None
            and strong_non_visual < 2
            and not (username_score is not None and username_score >= 85)
            and not (cfg.mode == "name_only" and display_score is not None)
            and not (cfg.mode == "username_only" and username_score is not None)
        ):
            label = _map_candidate_label(
                "Inconclusive", None, name_res, user_res, image_result, cfg.mode
            )
            return RiskAssessment(
                risk_level="Inconclusive",
                risk_score=None,
                confidence="Limited",
                candidate_label=label,
                detection_method=self._mode_label(),
                username_score=username_score,
                username_indicator=username_indicator,
                display_name_score=display_score,
                name_match_type=name_match_type,
                bio_score=bio_score,
                visual_score=None,
                image_match_score=None,
                image_match_type="unavailable",
                facial_similarity_score=None,
                available_signals=available,
                unavailable_signals=unavailable,
                reasons=reasons
                or ["Insufficient accessible profile data to evaluate similarity."],
                cautions=cautions
                + [
                    "Similarity scores are investigation indicators, not probabilities of impersonation."
                ],
                is_exact_own_handle=exact_own,
            )

        # Weighted composite over active available indicators
        weights: Dict[str, float] = {
            "name": max(0.0, cfg.weight_name),
            "username": max(0.0, cfg.weight_username),
            "image": max(0.0, cfg.weight_image),
            "facial": max(0.0, cfg.weight_facial),
            "bio": max(0.0, cfg.weight_bio),
        }
        score_map: Dict[str, Optional[float]] = {
            "name": display_score,
            "username": username_score,
            "image": image_match_score,
            "facial": facial_score,
            "bio": bio_score,
        }

        total_w = sum(weights[k] for k in available if score_map[k] is not None and weights[k] > 0)
        if total_w > 0:
            weighted_sum = sum(
                weights[k] * float(score_map[k])
                for k in available
                if score_map[k] is not None and weights[k] > 0
            )
            overall_score = round(weighted_sum / total_w, 1)
        else:
            vals = [float(score_map[k]) for k in available if score_map[k] is not None]
            overall_score = round(sum(vals) / len(vals), 1) if vals else 0.0

        if exact_own:
            cautions.append("Verify whether this URL is your own official account before reporting.")

        face_match = bool(image_result and image_result.face_match)
        face_mismatch = bool(
            image_result
            and image_result.face_match is False
            and (image_result.facial_status == "COMPARED" or image_result.status == "COMPARED")
        )
        img_matched = bool(
            image_result and (image_result.exact_match or image_result.image_match or face_match)
        )
        name_or_user_matched = bool(
            (name_res and name_res.is_match) or (user_res and user_res.is_match)
        )
        both_matched = bool(img_matched and name_or_user_matched)

        # Prioritization boost when BOTH name/username and image match in combined mode
        if cfg.mode in {"combined", "advanced"} and both_matched:
            overall_score = round(min(100.0, overall_score + 8.0), 1)
            reasons.append("Both identity text (name/username) and visual image indicators matched.")

        # Risk tier calibration with false-positive guards
        if exact_own and overall_score >= 70:
            risk_level = "Low Risk"
            reasons.append("Lowered because handle matches your own supplied username.")
        elif face_mismatch:
            overall_score = round(min(overall_score, 45.0), 1)
            if (
                (username_score is not None and username_score >= 85)
                and (bio_score is not None and bio_score >= 70)
            ):
                risk_level = "Medium Risk"
            else:
                risk_level = "Low Risk"
            reasons.append(
                "Profile image shows a different face than the reference photo, reducing impersonation risk."
            )
        elif cfg.mode == "image_only":
            if image_result and (image_result.exact_match or (image_match_score or 0) >= cfg.image_threshold or face_match):
                risk_level = "High Risk" if (image_result.exact_match or face_match) else "Medium Risk"
            elif overall_score >= 55:
                risk_level = "Medium Risk"
            else:
                risk_level = "Low Risk"
        elif cfg.mode == "name_only":
            exact_or_strong = (
                (name_res and name_res.match_type in {"exact", "partial"} and (display_score or 0) >= 88)
                and (user_res is not None and (user_res.is_match or (username_score or 0) >= 75))
            )
            if exact_or_strong and (bio_score is None or bio_score >= 55):
                risk_level = "High Risk" if (bio_score or 0) >= 65 else "Medium Risk"
            elif (name_res and name_res.is_match) or (user_res and user_res.is_match):
                if (display_score or 0) >= 85 or (username_score or 0) >= 80:
                    risk_level = "Medium Risk"
                else:
                    risk_level = "Low Risk"
            else:
                risk_level = "Low Risk"
        elif cfg.mode == "username_only":
            if user_res and user_res.is_match and (username_score or 0) >= 88:
                risk_level = "High Risk"
            elif user_res and user_res.is_match:
                risk_level = "Medium Risk"
            else:
                risk_level = "Low Risk"
        elif image_match_score is None and facial_score is None:
            strong_text_combo = (
                (username_score is not None and username_score >= 85)
                and (display_score is not None and display_score >= 85)
                and (bio_score is not None and bio_score >= 65)
            )
            if strong_text_combo:
                risk_level = "Medium Risk"
            elif (username_score is not None and username_score >= 85) or (
                display_score is not None and display_score >= 92
            ):
                risk_level = "Inconclusive"
                cautions.append(
                    "Name or handle matches closely, but no profile image was retrieved to verify visually."
                )
            else:
                risk_level = "Low Risk"
        else:
            high_visual = (visual_score is not None and visual_score >= 70) or face_match or bool(
                image_result and image_result.exact_match
            )
            high_identity_text = (username_score is not None and username_score >= 78) or (
                display_score is not None and display_score >= 88
            )
            if (high_visual and high_identity_text) or (
                overall_score >= 75 and len(available) >= 2
            ):
                risk_level = "High Risk"
            elif overall_score >= 50 or high_visual or (
                username_score is not None and username_score >= 82
            ):
                risk_level = "Medium Risk"
            else:
                risk_level = "Low Risk"

        if len(available) >= 3 and (image_match_score is not None or facial_score is not None):
            confidence = "High"
        elif len(available) >= 2:
            confidence = "Moderate"
        else:
            confidence = "Limited"

        if any(t in (candidate.handle or "").lower() for t in ("fan", "parody")):
            cautions.append(
                "Handle contains 'fan' or 'parody' — verify whether it is clearly labeled as non-official."
            )

        cautions.append(
            "Automated indicator only (not definitive proof or probability of impersonation); verify directly."
        )

        label = _map_candidate_label(
            risk_level, overall_score, name_res, user_res, image_result, cfg.mode
        )

        return RiskAssessment(
            risk_level=risk_level,
            risk_score=overall_score,
            confidence=confidence,
            candidate_label=label,
            detection_method=self._mode_label(),
            username_score=username_score,
            username_indicator=username_indicator,
            display_name_score=display_score,
            name_match_type=name_match_type,
            bio_score=bio_score,
            visual_score=visual_score,
            image_match_score=image_match_score,
            image_match_type=image_match_type,
            facial_similarity_score=facial_score,
            available_signals=available,
            unavailable_signals=unavailable,
            reasons=reasons,
            cautions=cautions,
            is_exact_own_handle=exact_own,
            both_name_and_image_matched=both_matched,
        )


def assess_impersonation_risk(
    legit: LegitimateAccountInput,
    candidate: CandidateAccountData,
    image_result: Optional[ImageComparisonResult],
    config: Optional[DetectionConfig] = None,
) -> RiskAssessment:
    """Backwards-compatible function delegating to DetectionScoringService."""
    return DetectionScoringService(config=config).assess(legit, candidate, image_result)
