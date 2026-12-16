"""End-to-end Flask route, background job, and export report tests."""

import json
from io import BytesIO
from pathlib import Path

from PIL import Image

from app import create_app
from config import AppConfig


def _make_image_bytes(color=(40, 140, 70)) -> bytes:
    buf = BytesIO()
    Image.new("RGB", (96, 96), color=color).save(buf, format="PNG")
    return buf.getvalue()


def _test_config(tmp_path: Path) -> AppConfig:
    return AppConfig(
        base_dir=tmp_path,
        upload_folder=tmp_path / "uploads",
        scraped_folder=tmp_path / "scraped",
        secret_key="test-secret-key",
        wtf_csrf_enabled=False,
        require_auth=False,
        serpapi_key="",
        enable_selenium_scraping=False,
        enable_public_metadata_fetch=False,
    )


def test_index_and_health_endpoints(tmp_path: Path):
    app = create_app(_test_config(tmp_path))
    client = app.test_client()

    res = client.get("/")
    assert res.status_code == 200
    assert b"Social Media Impersonation Detector" in res.data

    health = client.get("/health")
    assert health.status_code == 200
    payload = health.get_json()
    assert payload["status"] == "ok"


def test_manual_sync_scan_and_exports_cleanup_uploads(tmp_path: Path):
    cfg = _test_config(tmp_path)
    app = create_app(cfg)
    client = app.test_client()

    img_bytes = _make_image_bytes()
    resp = client.post(
        "/",
        data={
            "name": "Jane Doe",
            "username": "janedoe",
            "bio": "Security researcher",
            "manual_urls": "https://www.instagram.com/janedoe_official/\nhttps://x.com/janed0e",
            "image": (BytesIO(img_bytes), "ref.png"),
            "candidate_image": (BytesIO(img_bytes), "suspect.png"),
            "mode": "sync",
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 200
    html = resp.data.decode("utf-8")
    assert "janedoe_official" in html
    assert "Investigation Notice:" in html

    # Temporary uploaded files must be cleaned up after scan completes
    remaining_uploads = [p for p in cfg.upload_folder.iterdir() if p.is_file()]
    assert remaining_uploads == []


def test_async_scan_polling_and_json_html_exports(tmp_path: Path):
    cfg = _test_config(tmp_path)
    app = create_app(cfg)
    client = app.test_client()

    resp = client.post(
        "/",
        data={
            "name": "Jane Doe",
            "username": "janedoe",
            "manual_urls": "https://www.instagram.com/janedoe_official/",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 302
    location = resp.headers["Location"]
    job_id = location.rstrip("/").split("/")[-1]

    # Wait briefly for background thread to complete
    manager = app.config["JOB_MANAGER"]
    for _ in range(30):
        job = manager.get_job(job_id)
        if job and job["status"] == "completed":
            break
        import time
        time.sleep(0.05)

    api_res = client.get(f"/api/scan/{job_id}")
    assert api_res.status_code == 200
    assert api_res.get_json()["status"] == "completed"

    page_res = client.get(f"/scan/{job_id}")
    assert page_res.status_code == 200
    assert b"janedoe_official" in page_res.data

    json_res = client.get(f"/export/{job_id}.json")
    assert json_res.status_code == 200
    exported = json.loads(json_res.data.decode("utf-8"))
    assert exported["summary"]["total_candidates"] == 1

    html_res = client.get(f"/export/{job_id}.html")
    assert html_res.status_code == 200
    assert b"Social Media Impersonation Investigation Report" in html_res.data


def test_invalid_upload_rejected_gracefully(tmp_path: Path):
    cfg = _test_config(tmp_path)
    app = create_app(cfg)
    client = app.test_client()

    resp = client.post(
        "/",
        data={
            "name": "Jane Doe",
            "manual_urls": "https://x.com/janedoe",
            "image": (BytesIO(b"not-an-image"), "bad.jpg"),
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 400
    assert b"not a recognized image" in resp.data
