"""Tests for user authentication, session security, and per-user history isolation."""

from pathlib import Path

from app import create_app
from config import AppConfig


def _auth_cfg(tmp_path: Path) -> AppConfig:
    return AppConfig(
        base_dir=tmp_path,
        upload_folder=tmp_path / "uploads",
        scraped_folder=tmp_path / "scraped",
        secret_key="test-auth-secret",
        wtf_csrf_enabled=False,
        require_auth=True,
        serpapi_key="",
        enable_selenium_scraping=False,
        enable_public_metadata_fetch=False,
    )


def test_unauthenticated_access_blocked_and_health_open(tmp_path: Path):
    app = create_app(_auth_cfg(tmp_path))
    client = app.test_client()

    assert client.get("/health").status_code == 200
    assert client.get("/login").status_code == 200
    assert client.get("/register").status_code == 200

    res = client.get("/", follow_redirects=False)
    assert res.status_code == 302
    assert "/login" in res.headers["Location"]

    api_res = client.get("/api/scan/abc123")
    assert api_res.status_code == 401


def test_per_user_history_results_and_settings_isolation(tmp_path: Path):
    app = create_app(_auth_cfg(tmp_path))
    alice = app.test_client()
    bob = app.test_client()

    # Alice registers and runs a scan
    reg_a = alice.post(
        "/register",
        data={"username": "alice_soc", "password": "Password123!", "confirm_password": "Password123!"},
        follow_redirects=False,
    )
    assert reg_a.status_code == 302

    scan_a = alice.post(
        "/investigate",
        data={
            "detection_mode": "name_only",
            "name": "Alice Target",
            "manual_urls": "https://www.instagram.com/alice_target_fake/",
            "mode": "sync",
        },
    )
    assert scan_a.status_code == 200
    alice_job_id = app.config["JOB_MANAGER"].get_latest_job(
        owner_id=app.config["AUTH_STORE"].authenticate("alice_soc", "Password123!").user_id
    )["job_id"]

    # Alice customizes her theme
    alice.post("/api/theme", json={"theme": "light"})

    # Bob registers in a separate session
    reg_b = bob.post(
        "/register",
        data={"username": "bob_soc", "password": "Password456!", "confirm_password": "Password456!"},
        follow_redirects=False,
    )
    assert reg_b.status_code == 302

    # Bob cannot see Alice's scan anywhere
    assert b"Alice Target" not in bob.get("/").data
    assert b"Alice Target" not in bob.get("/history").data
    assert b"Alice Target" not in bob.get("/reports").data
    assert b"Alice Target" not in bob.get("/results").data
    assert bob.get(f"/scan/{alice_job_id}").status_code == 404
    assert bob.get(f"/api/scan/{alice_job_id}").status_code == 404
    assert bob.get(f"/export/{alice_job_id}.json").status_code == 404
    assert bob.post(f"/api/scan/{alice_job_id}/delete").status_code == 404
    assert (
        bob.post(
            f"/api/scan/{alice_job_id}/review",
            json={"candidate_id": "cand_1", "review_status": "suspected"},
        ).status_code
        == 404
    )

    # Bob's theme remains isolated (default 'dark')
    assert b'data-theme="dark"' in bob.get("/").data

    # Logout blocks access again
    bob.post("/logout")
    assert bob.get("/history", follow_redirects=False).status_code == 302


def test_auth_rate_limit_and_private_upload_folders(tmp_path: Path):
    default_cfg = AppConfig()
    assert "static" not in default_cfg.upload_folder.parts
    assert "static" not in default_cfg.scraped_folder.parts

    cfg = _auth_cfg(tmp_path)
    cfg.auth_rate_limit_per_minute = 3
    app = create_app(cfg)
    client = app.test_client()

    for _ in range(3):
        resp = client.post("/login", data={"username": "nobody", "password": "wrongpassword"})
        assert resp.status_code == 401

    throttled = client.post("/login", data={"username": "nobody", "password": "wrongpassword"})
    assert throttled.status_code == 429
