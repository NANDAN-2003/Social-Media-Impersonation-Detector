"""Tests for refactored scrapers and official API provider adapters."""

from pathlib import Path
from unittest.mock import MagicMock, patch

from scraper.api_providers import fetch_x_profile_official
from scraper.base import ScraperStatus
from scraper.facebook_scraper import FacebookScraper
from scraper.instagram_scraper import InstagramScraper
from scraper.twitter_scraper import TwitterScraper


def test_unconfigured_scrapers_report_status_without_launching_browser(tmp_path: Path):
    with InstagramScraper(username="", password="") as ig:
        res = ig.fetch_profile("https://www.instagram.com/janedoe/", tmp_path / "ig.jpg", "janedoe")
        assert res.status == ScraperStatus.UNCONFIGURED

    with FacebookScraper(username="", password="") as fb:
        res = fb.fetch_profile("https://www.facebook.com/janedoe/", tmp_path / "fb.jpg", "janedoe")
        assert res.status == ScraperStatus.UNCONFIGURED

    with TwitterScraper(username="", password="") as tw:
        res = tw.fetch_profile("https://x.com/janedoe", tmp_path / "tw.jpg", "janedoe")
        assert res.status == ScraperStatus.UNCONFIGURED


def test_facebook_extract_profile_image_preserves_xlink_href():
    fb = FacebookScraper(username="u", password="p")
    mock_driver = MagicMock()
    svg_el = MagicMock()
    svg_el.get_attribute.side_effect = lambda attr: (
        "https://scontent.xx.fbcdn.net/v/avatar.jpg" if attr == "xlink:href" else None
    )
    mock_driver.find_elements.return_value = [svg_el]

    extracted = fb._extract_profile_image_url(mock_driver)
    assert extracted == "https://scontent.xx.fbcdn.net/v/avatar.jpg"


@patch("scraper.api_providers.safe_download_image")
@patch("scraper.api_providers.requests.get")
def test_x_official_api_provider_success(mock_get, mock_dl, tmp_path: Path):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "data": {
            "username": "janedoe",
            "name": "Jane Doe",
            "description": "Security Engineer",
            "profile_image_url": "https://pbs.twimg.com/profile_images/1/pic_normal.jpg",
        }
    }
    mock_get.return_value = mock_resp
    save_path = tmp_path / "x.jpg"
    mock_dl.return_value = save_path

    profile = fetch_x_profile_official(
        handle="janedoe",
        profile_url="https://x.com/janedoe",
        save_path=save_path,
        bearer_token="bearer_test",
    )
    assert profile.status == ScraperStatus.OK
    assert profile.display_name == "Jane Doe"
    assert profile.bio == "Security Engineer"
    assert profile.image_path == str(save_path)
    mock_dl.assert_called_once()
