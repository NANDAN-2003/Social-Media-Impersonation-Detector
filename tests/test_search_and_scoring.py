"""Tests for URL filtering, SerpAPI discovery, and multi-signal risk scoring."""

from unittest.mock import MagicMock

import pytest

from image_compare import ImageComparisonResult
from services.scoring import (
    CandidateAccountData,
    LegitimateAccountInput,
    assess_impersonation_risk,
)
from services.search import (
    PlatformSearchService,
    SearchError,
    build_search_query,
    filter_facebook_profiles,
    filter_instagram_profiles,
    parse_manual_profile_urls,
    search_social_candidates,
)


def test_url_filters_preserve_profiles_and_drop_noise():
    ig_urls = [
        "https://www.instagram.com/jane_doe/",
        "https://instagram.com/jane_doe",
        "https://www.instagram.com/jane_doe/reels/",
        "https://www.instagram.com/explore/",
        "https://www.instagram.com/p/ABC123/",
        "https://www.instagram.com/popular/jane-doe/",
        "https://evilinstagram.com/jane_doe/",
    ]
    assert filter_instagram_profiles(ig_urls) == ["https://www.instagram.com/jane_doe/"]

    fb_urls = [
        "https://www.facebook.com/profile.php?id=123456789",
        "https://www.facebook.com/groups/123/",
        "https://www.facebook.com/login/",
        "https://m.facebook.com/janedoe.official",
        "https://www.facebook.com/janedoe.official/",
        "https://www.facebook.com/janedoe.official/albums/12345/",
        "https://www.facebook.com/p/Jane-Doe-61597154874923/",
    ]
    assert filter_facebook_profiles(fb_urls) == [
        "https://www.facebook.com/profile.php?id=123456789",
        "https://www.facebook.com/janedoe.official/",
        "https://www.facebook.com/p/Jane-Doe-61597154874923/",
    ]


def test_parse_manual_profile_urls_supports_x_and_linkedin():
    raw = """
    https://x.com/janed0e_official
    https://twitter.com/janed0e_official
    https://www.linkedin.com/in/jane-doe-123/
    https://www.linkedin.com/jobs/view/12345/
    """
    cands = parse_manual_profile_urls(raw)
    assert len(cands) == 2
    assert cands[0].platform == "twitter"
    assert cands[0].url == "https://x.com/janed0e_official"
    assert cands[1].platform == "linkedin"


def test_search_social_candidates_extracts_title_and_snippet():
    mock_session = MagicMock()
    mock_resp = MagicMock()
    mock_resp.json.return_value = {
        "organic_results": [
            {
                "link": "https://www.instagram.com/jane_doe_official/",
                "title": "Jane Doe (@jane_doe_official) • Instagram",
                "snippet": "Digital artist and security researcher in Seattle.",
            },
            {
                "link": "https://www.instagram.com/reel/XYZ/",
                "title": "Reel",
                "snippet": "Ignored reel",
            },
        ]
    }
    mock_session.get.return_value = mock_resp

    cands = search_social_candidates(
        name="Jane Doe", username="janedoe", api_key="test_key", session=mock_session
    )
    assert len(cands) == 1
    assert cands[0].handle == "jane_doe_official"
    assert "security researcher" in cands[0].snippet


def test_search_social_candidates_handles_api_error():
    mock_session = MagicMock()
    mock_resp = MagicMock()
    mock_resp.json.return_value = {"error": "Invalid API key"}
    mock_session.get.return_value = mock_resp

    with pytest.raises(SearchError):
        search_social_candidates(name="Jane Doe", api_key="bad_key", session=mock_session)


def test_risk_assessment_high_risk_vs_inconclusive_vs_own_account():
    legit = LegitimateAccountInput(
        name="Jane Doe",
        username="janedoe",
        bio="Security researcher and Python developer",
    )

    # 1. Impersonation candidate with visual + handle + bio match -> High Risk
    impostor = CandidateAccountData(
        url="https://www.instagram.com/janedoe_official/",
        platform="instagram",
        handle="janedoe_official",
        display_name="Jane Doe",
        bio_text="Security researcher and Python developer",
        scrape_status="ok",
    )
    img_match = ImageComparisonResult(
        status="COMPARED",
        face_available=True,
        face_match=True,
        face_distance=0.28,
        face_similarity_pct=76.7,
        perceptual_similarity_pct=88.0,
        structural_similarity_pct=80.0,
        combined_visual_pct=78.7,
        explanation="Facial features show visual similarity.",
    )
    high = assess_impersonation_risk(legit, impostor, img_match)
    assert high.risk_level == "High Risk"
    assert high.risk_score is not None and high.risk_score >= 75

    # 2. Auth-blocked candidate with minimal metadata -> Inconclusive (not false mismatch)
    blocked = CandidateAccountData(
        url="https://www.facebook.com/random123/",
        platform="facebook",
        handle="random123",
        scrape_status="auth_required",
        scrape_error="Login wall encountered.",
    )
    inconclusive = assess_impersonation_risk(legit, blocked, None)
    assert inconclusive.risk_level == "Inconclusive"
    assert any("blocked" in c.lower() for c in inconclusive.cautions)

    # 3. Exact own handle safeguard -> Low Risk with caution
    own = CandidateAccountData(
        url="https://www.instagram.com/janedoe/",
        platform="instagram",
        handle="janedoe",
        display_name="Jane Doe",
        scrape_status="ok",
    )
    own_res = assess_impersonation_risk(legit, own, img_match)
    assert own_res.is_exact_own_handle is True
    assert own_res.risk_level == "Low Risk"


def test_different_name_linkedin_and_face_mismatch_not_false_positive():
    legit = LegitimateAccountInput(name="Devanandanan c", username="nandan")

    # Slightly different LinkedIn name with no image retrieved -> Low Risk (not High/Medium)
    li_other = CandidateAccountData(
        url="https://www.linkedin.com/in/devanandanan-nair-1234abcd",
        platform="linkedin",
        handle="devanandanan-nair-1234abcd",
        search_title="Devanandanan Nair - Software Engineer | LinkedIn",
        scrape_status="unsupported",
    )
    li_res = assess_impersonation_risk(legit, li_other, None)
    assert li_res.risk_level == "Low Risk"

    # Candidate with similar name but verified DIFFERENT face -> Low Risk
    diff_face = ImageComparisonResult(
        status="COMPARED",
        face_available=True,
        face_match=False,
        face_distance=0.78,
        face_similarity_pct=35.0,
        perceptual_similarity_pct=60.0,
        structural_similarity_pct=65.0,
        combined_visual_pct=8.8,
        explanation="Different face detected.",
    )
    ig_other = CandidateAccountData(
        url="https://www.instagram.com/devanandanan_k/",
        platform="instagram",
        handle="devanandanan_k",
        display_name="Devanandanan K",
        scrape_status="ok",
    )
    face_res = assess_impersonation_risk(legit, ig_other, diff_face)
    assert face_res.risk_level == "Low Risk"


def test_multi_platform_search_balances_ig_fb_x_and_linkedin():
    mock_session = MagicMock()

    def _fake_get(_url, params=None, timeout=12):
        q = params["q"]
        resp = MagicMock()
        if "site:instagram.com" in q:
            links = [{"link": "https://www.instagram.com/user_ig/", "title": "User IG"}]
        elif "site:facebook.com" in q:
            links = [{"link": "https://www.facebook.com/user_fb/", "title": "User FB"}]
        elif "site:x.com" in q:
            links = [{"link": "https://x.com/user_x", "title": "User X"}]
        else:
            links = [
                {"link": f"https://www.linkedin.com/in/user-li-{i}", "title": f"User LI {i}"}
                for i in range(6)
            ]
        resp.json.return_value = {"organic_results": links}
        return resp

    mock_session.get.side_effect = _fake_get
    cands = search_social_candidates(
        name="User Name", username="username", api_key="test_key", max_results=10, session=mock_session
    )
    platforms = [c.platform for c in cands]
    assert "instagram" in platforms
    assert "facebook" in platforms
    assert "twitter" in platforms
    assert platforms.count("linkedin") <= 2


def test_empty_serpapi_results_do_not_emit_api_error_warning():
    mock_session = MagicMock()
    mock_resp = MagicMock()
    mock_resp.json.return_value = {
        "error": "Google hasn't returned any results for this query."
    }
    mock_session.get.return_value = mock_resp

    svc = PlatformSearchService(api_key="test_key", session=mock_session)
    res = svc.search_text_profiles(
        name="Devanandanan c",
        username="nandan19",
        platforms=["instagram", "linkedin"],
    )
    assert res.candidates == []
    assert res.warnings == []

    rev_res = svc.search_reverse_image_url(
        "https://example.com/avatar.jpg",
        platforms=["instagram"],
    )
    assert rev_res.candidates == []
    assert rev_res.warnings == []


def test_linkedin_strict_query_retries_unquoted_and_formats_site_cleanly():
    assert (
        build_search_query("Devanandanan c", "nandan19", site_filter="site:instagram.com")
        == '("Devanandanan c" OR Devanandanan OR nandan19) site:instagram.com'
    )

    mock_session = MagicMock()
    queries_seen = []

    def _fake_get(_url, params=None, timeout=12):
        q = params["q"]
        queries_seen.append(q)
        resp = MagicMock()
        if '"Devanandanan c"' in q:
            resp.json.return_value = {
                "error": "Google hasn't returned any results for this query."
            }
        else:
            resp.json.return_value = {
                "organic_results": [
                    {
                        "link": "https://www.linkedin.com/in/devanandanan-c-1234abcd",
                        "title": "Devanandanan Chandran | LinkedIn",
                    }
                ]
            }
        return resp

    mock_session.get.side_effect = _fake_get
    svc = PlatformSearchService(api_key="test_key", session=mock_session)
    res = svc.search_text_profiles(
        name="Devanandanan c",
        username="nandan19",
        platforms=["linkedin"],
    )
    assert len(queries_seen) == 2
    assert '"Devanandanan c" site:linkedin.com' == queries_seen[0]
    assert "Devanandanan c site:linkedin.com" == queries_seen[1]
    assert len(res.candidates) == 1
    assert res.candidates[0].platform == "linkedin"


def test_keyword_fallback_recovers_profiles_when_site_operator_returns_empty():
    mock_session = MagicMock()

    def _fake_get(_url, params=None, timeout=12):
        q = params["q"]
        resp = MagicMock()
        if "site:" in q:
            resp.json.return_value = {"organic_results": []}
        elif "twitter" in q:
            resp.json.return_value = {
                "organic_results": [
                    {
                        "link": "https://x.com/imVkohli/status/123456789",
                        "title": "Virat Kohli on X",
                    }
                ]
            }
        elif "instagram" in q:
            resp.json.return_value = {
                "organic_results": [
                    {
                        "link": "https://www.instagram.com/virat.kohli/?hl=en",
                        "title": "Virat Kohli (@virat.kohli) • Instagram",
                    }
                ]
            }
        else:
            resp.json.return_value = {"organic_results": []}
        return resp

    mock_session.get.side_effect = _fake_get
    svc = PlatformSearchService(api_key="test_key", session=mock_session)
    res = svc.search_text_profiles(
        name="Virat Kohli",
        username="virat.kohli",
        platforms=["instagram", "twitter"],
    )
    urls = [c.url for c in res.candidates]
    assert "https://www.instagram.com/virat.kohli/" in urls
    assert "https://x.com/imVkohli" in urls
    assert res.warnings == []
