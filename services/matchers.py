"""Modular NameMatcher and UsernameMatcher components for identity-indicator analysis."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from rapidfuzz import fuzz

_IMPERSONATION_TOKENS = {
    "official",
    "real",
    "thereal",
    "iam",
    "backup",
    "alt",
    "hq",
    "support",
    "help",
    "verified",
    "team",
    "fan",
    "parody",
}

_LEET_MAP = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "$": "s",
})

_UNICODE_CONFUSABLES = str.maketrans({
    # Cyrillic lookalikes
    "а": "a", "е": "e", "ё": "e", "і": "i", "ї": "i", "о": "o",
    "р": "p", "с": "c", "у": "y", "х": "x", "к": "k", "м": "m",
    "т": "t", "в": "b", "н": "h",
    # Greek lookalikes
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "μ": "m",
    "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "y", "χ": "x",
})


def _fold_confusables(text: str) -> Tuple[str, bool]:
    """Normalize NFKC/accents and map Cyrillic/Greek confusable characters to ASCII."""
    raw = (text or "").strip().lower()
    nfkc = unicodedata.normalize("NFKC", raw)
    mapped = nfkc.translate(_UNICODE_CONFUSABLES)
    decomposed = unicodedata.normalize("NFKD", mapped)
    ascii_folded = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    changed = ascii_folded != raw and any(ord(ch) > 127 for ch in raw)
    return ascii_folded, changed


@dataclass
class NameMatchResult:
    """Structured result from NameMatcher."""

    score: Optional[float]
    match_type: str  # exact | partial | fuzzy | none | unavailable
    is_match: bool
    source: str
    matched_text: str
    explanation: str


@dataclass
class UsernameMatchResult:
    """Structured result from UsernameMatcher."""

    score: Optional[float]
    match_type: str  # exact | own_handle | variation | fuzzy | none | unavailable
    is_match: bool
    is_exact_own_handle: bool
    flags: List[str] = field(default_factory=list)
    explanation: str = ""


def normalize_name(value: str) -> str:
    """Lowercase, strip punctuation, and collapse repeated whitespace."""
    cleaned = re.sub(r"[^\w\s]", " ", (value or "").lower())
    return re.sub(r"\s+", " ", cleaned).strip()


def extract_display_name(candidate_display_name: str, search_title: str) -> Tuple[str, str]:
    """Return (display_name_text, source_label) from scraped profile or search title."""
    direct = (candidate_display_name or "").strip()
    if direct:
        return direct, "profile display name"
    title = (search_title or "").strip()
    if title:
        cleaned = re.split(
            r"\s+(?:[•|\-|—]\s+|\bon X\b)|\s*\(@", title, maxsplit=1
        )[0].strip()
        if cleaned:
            return cleaned, "search result title"
    return "", "unavailable"


def _initials_compatible(tokens_a: List[str], tokens_b: List[str]) -> bool:
    """Detect initial/abbreviation equivalence such as 'Devanandanan C' vs 'Devanandanan Chandran'."""
    if len(tokens_a) < 2 or len(tokens_b) < 2:
        return False
    if tokens_a[0] != tokens_b[0]:
        return False
    last_a, last_b = tokens_a[-1], tokens_b[-1]
    if len(last_a) == 1 and last_b.startswith(last_a):
        return True
    if len(last_b) == 1 and last_a.startswith(last_b):
        return True
    return False


class NameMatcher:
    """Evaluates display-name similarity with exact, partial, abbreviation, and fuzzy modes."""

    def __init__(self, strategy: str = "fuzzy", threshold: float = 65.0) -> None:
        self.strategy = strategy if strategy in {"exact", "fuzzy"} else "fuzzy"
        self.threshold = max(0.0, min(100.0, float(threshold)))

    def match(
        self, legit_name: str, candidate_display_name: str = "", search_title: str = ""
    ) -> NameMatchResult:
        ref = normalize_name(legit_name)
        if not ref:
            return NameMatchResult(
                score=None,
                match_type="unavailable",
                is_match=False,
                source="unavailable",
                matched_text="",
                explanation="No reference name provided for name comparison.",
            )

        raw_cand, source_label = extract_display_name(candidate_display_name, search_title)
        cand = normalize_name(raw_cand)
        if not cand:
            return NameMatchResult(
                score=None,
                match_type="unavailable",
                is_match=False,
                source="unavailable",
                matched_text="",
                explanation="Candidate display name unavailable.",
            )

        if ref == cand:
            return NameMatchResult(
                score=100.0,
                match_type="exact",
                is_match=True,
                source=source_label,
                matched_text=raw_cand,
                explanation=f"Exact normalized display name match ('{raw_cand}') via {source_label}.",
            )

        if self.strategy == "exact":
            score = round(float(fuzz.ratio(ref, cand)), 1)
            return NameMatchResult(
                score=score,
                match_type="none",
                is_match=False,
                source=source_label,
                matched_text=raw_cand,
                explanation=f"Display name '{raw_cand}' does not exactly match '{legit_name}'.",
            )

        ref_tokens = ref.split()
        cand_tokens = cand.split()
        ratio = float(fuzz.ratio(ref, cand))
        token_sort = float(fuzz.token_sort_ratio(ref, cand))
        token_set = float(fuzz.token_set_ratio(ref, cand))
        blended = (0.45 * ratio) + (0.35 * token_sort) + (0.20 * token_set)

        # Abbreviation / initial bonus (e.g. "Jane D" vs "Jane Doe")
        if _initials_compatible(ref_tokens, cand_tokens):
            blended = max(blended, 88.0)
            match_kind = "partial"
        elif all(tok in cand_tokens for tok in ref_tokens) or all(
            tok in ref_tokens for tok in cand_tokens
        ):
            blended = max(blended, 82.0)
            match_kind = "partial"
        else:
            match_kind = "fuzzy"

        score = round(min(100.0, blended), 1)
        is_match = score >= self.threshold
        if not is_match:
            match_kind = "none"
            explanation = f"Low display name similarity ({score}% < {self.threshold}%) for '{raw_cand}'."
        else:
            explanation = (
                f"{match_kind.title()} display name match ({score}%) for '{raw_cand}' via {source_label}."
            )

        return NameMatchResult(
            score=score,
            match_type=match_kind,
            is_match=is_match,
            source=source_label,
            matched_text=raw_cand,
            explanation=explanation,
        )


def _normalize_handle(handle: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (handle or "").strip().lstrip("@").lower())


def _strip_impersonation_affixes(handle: str) -> Tuple[str, List[str]]:
    raw_lower = (handle or "").strip().lstrip("@").lower()
    # Strip trailing LinkedIn random hex IDs before token splitting
    raw_lower = re.sub(r"-[0-9a-f]{6,}$", "", raw_lower)
    flags: List[str] = []

    tokens = [t for t in re.split(r"[._-]+", raw_lower) if t]
    kept: List[str] = []
    for tok in tokens:
        if tok in _IMPERSONATION_TOKENS:
            flags.append(f"Contains impersonation modifier '{tok}'")
        elif tok.isdigit():
            flags.append("Contains numeric suffix")
        else:
            kept.append(tok)

    stripped = "".join(kept) or _normalize_handle(raw_lower)
    no_digits = re.sub(r"\d+$", "", stripped)
    if no_digits and no_digits != stripped:
        flags.append("Contains numeric suffix")
        stripped = no_digits
    return stripped, list(dict.fromkeys(flags))


def generate_username_variations(legit_name: str) -> List[str]:
    """Generate common handle patterns from a full name (e.g. janedoe, jdoe, jane)."""
    tokens = [t for t in normalize_name(legit_name).split() if t]
    if not tokens:
        return []
    variations = ["".join(tokens)]
    if len(tokens) >= 2:
        variations.append(f"{tokens[0]}{tokens[-1]}")
        variations.append(f"{tokens[0][0]}{tokens[-1]}")
        if len(tokens[0]) >= 3:
            variations.append(tokens[0])
    elif len(tokens[0]) >= 3:
        variations.append(tokens[0])
    return list(dict.fromkeys(variations))


class UsernameMatcher:
    """Evaluates handle similarity, impersonation modifiers, homoglyphs, and name variations."""

    def __init__(self, strategy: str = "fuzzy", threshold: float = 70.0) -> None:
        self.strategy = strategy if strategy in {"exact", "fuzzy"} else "fuzzy"
        self.threshold = max(0.0, min(100.0, float(threshold)))

    def match(
        self, legit_username: str, legit_name: str, candidate_handle: str
    ) -> UsernameMatchResult:
        cand_raw_orig = (candidate_handle or "").strip().lstrip("@").lower()
        cand_folded, unicode_homoglyph = _fold_confusables(cand_raw_orig)
        cand_clean = re.sub(r"-[0-9a-f]{6,}$", "", cand_folded)
        if not cand_clean:
            return UsernameMatchResult(
                score=None,
                match_type="unavailable",
                is_match=False,
                is_exact_own_handle=False,
                explanation="Candidate username unavailable.",
            )

        explicit_raw, _ = _fold_confusables((legit_username or "").strip().lstrip("@").lower())
        explicit_handle = explicit_raw
        targets: List[str] = []
        if explicit_handle:
            targets.append(explicit_handle)
        targets.extend(generate_username_variations(legit_name))
        targets = list(dict.fromkeys(t for t in targets if t))
        if not targets:
            return UsernameMatchResult(
                score=None,
                match_type="unavailable",
                is_match=False,
                is_exact_own_handle=False,
                explanation="No reference username or name provided.",
            )

        cand_norm = _normalize_handle(cand_clean)
        cand_stripped, affix_flags = _strip_impersonation_affixes(cand_clean)

        exact_own = bool(
            explicit_handle
            and (cand_clean == explicit_handle or cand_norm == _normalize_handle(explicit_handle))
        )
        if exact_own:
            return UsernameMatchResult(
                score=100.0,
                match_type="own_handle",
                is_match=True,
                is_exact_own_handle=True,
                explanation="Handle exactly matches your supplied username (may be your own account).",
            )

        if self.strategy == "exact":
            primary = explicit_handle or targets[0]
            p_norm = _normalize_handle(primary)
            is_exact = cand_norm == p_norm
            score = 100.0 if is_exact else round(float(fuzz.ratio(cand_norm, p_norm)), 1)
            return UsernameMatchResult(
                score=score,
                match_type="exact" if is_exact else "none",
                is_match=is_exact,
                is_exact_own_handle=False,
                explanation=(
                    f"Exact handle match for '@{candidate_handle}'."
                    if is_exact
                    else f"Handle '@{candidate_handle}' is not an exact match."
                ),
            )

        best_score = 0.0
        best_target = targets[0]
        leet_flagged = False
        used_affix_strip = False

        for idx, target in enumerate(targets):
            t_norm = _normalize_handle(target)
            t_stripped, _ = _strip_impersonation_affixes(target)

            direct_sim = float(fuzz.ratio(cand_norm, t_norm))
            stripped_sim = float(fuzz.ratio(cand_stripped, t_stripped))
            leet_sim = float(fuzz.ratio(cand_stripped.translate(_LEET_MAP), t_stripped))
            local_best = max(direct_sim, stripped_sim, leet_sim)

            # Slight discount when comparing against auto-derived name variations vs explicit handle
            if explicit_handle and idx > 0:
                local_best *= 0.92

            if local_best > best_score:
                best_score = local_best
                best_target = target
                leet_flagged = leet_sim > stripped_sim + 5 and leet_sim >= 80
                used_affix_strip = bool(affix_flags) and stripped_sim >= 75

        score = round(min(100.0, best_score), 1)
        flags: List[str] = []
        if leet_flagged or unicode_homoglyph:
            flags.append("Possible lookalike/homoglyph character substitution in handle")
        if used_affix_strip:
            flags.extend(affix_flags)

        is_match = score >= self.threshold
        if not is_match:
            match_type = "none"
            explanation = f"Low handle similarity ({score}% < {self.threshold}%) for '@{candidate_handle}'."
        elif used_affix_strip or leet_flagged or unicode_homoglyph:
            match_type = "variation"
            explanation = (
                f"Handle '@{candidate_handle}' resembles variation of '{best_target}' ({score}%)."
            )
        else:
            match_type = "fuzzy"
            explanation = f"Handle '@{candidate_handle}' similarity to '{best_target}': {score}%."

        return UsernameMatchResult(
            score=score,
            match_type=match_type,
            is_match=is_match,
            is_exact_own_handle=False,
            flags=flags,
            explanation=explanation,
        )
