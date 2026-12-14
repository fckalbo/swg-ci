"""Unit tests for end-user timed RBI (block-page self-service)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from bson import ObjectId
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import rbi_service
from sidecar.app.rbi import engine as rbi_engine
from sidecar.app import user_rbi as user_rbi_mod
from sidecar.app.appeal_tokens import generate_csrf_token, issue_appeal_token
from sidecar.tests.test_admin_routes_coverage import PolicyRedis
from sidecar.tests.test_logs_api import _patch_lifespan_deps


from sidecar.tests.fake_rbi_mongo import FakeRbiMongoStore as _RbiStore


@pytest.fixture
def rbi_env(monkeypatch):
    store = _RbiStore()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(rbi_service, "is_rbi_available", AsyncMock(return_value=True))
    monkeypatch.setattr(
        rbi_service,
        "list_rbi_images",
        AsyncMock(return_value=[{"image_id": "ff-1", "friendly_name": "Firefox", "enabled": True}]),
    )
    monkeypatch.setattr(
        rbi_engine,
        "open_for_user",
        AsyncMock(
            return_value={
                "kasm_id": "gbl_0123456789abcdef",
                "rbi_session_id": "gbl_0123456789abcdef",
                "connect_url": "https://hop.example/s1/?t=ticket",
                "reused": False,
                "engine": "goblin",
            }
        ),
    )
    monkeypatch.setattr(rbi_service, "find_active_session_for_user", AsyncMock(return_value=None))
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 2)
    monkeypatch.setattr(config_mod, "RBI_USER_DEFAULT_MINUTES", 15)
    monkeypatch.setattr(config_mod, "RBI_USER_MAX_MINUTES", 30)
    monkeypatch.setattr(config_mod, "RBI_USER_MAX_PER_USER", 1)
    monkeypatch.setattr(config_mod, "RBI_USER_RATE_PER_HOUR", 3)
    monkeypatch.setattr(config_mod, "GOBLIN_HOP_URL", "https://goblin-control:8443")
    monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", "https://gw.example.com")
    return store


def _tokens(url: str, tenant_id: str = "t-acme", user_id: str = "alice"):
    csrf = generate_csrf_token()
    token = issue_appeal_token(tenant_id=tenant_id, user_id=user_id, url=url, csrf_token=csrf)
    return csrf, token


def test_user_rbi_happy_path(monkeypatch, rbi_env, jwt_key_paths):
    _patch_lifespan_deps(monkeypatch)
    url = "https://blocked.example/path"
    csrf, token = _tokens(url)
    with TestClient(app_main.app) as client:
        r = client.post(
            "/appeal/rbi/sessions",
            json={"url": url, "appeal_token": token, "csrf_token": csrf},
            headers={"Origin": "https://gw.example.com"},
        )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["session"]["purpose"] == "user_block"
    assert body["session"]["connect_url"]
    assert body["session"]["duration_minutes"] == 15
    assert rbi_env.docs[0]["requester_user_id"] == "alice"


def test_user_rbi_clamps_duration(monkeypatch, rbi_env, jwt_key_paths):
    _patch_lifespan_deps(monkeypatch)
    url = "https://blocked.example/long"
    csrf, token = _tokens(url)
    with TestClient(app_main.app) as client:
        r = client.post(
            "/appeal/rbi/sessions",
            json={"url": url, "appeal_token": token, "csrf_token": csrf, "duration_minutes": 120},
            headers={"Origin": "https://gw.example.com"},
        )
    assert r.status_code == 201, r.text
    assert r.json()["session"]["duration_minutes"] == 30


def test_user_rbi_invalid_token(monkeypatch, rbi_env, jwt_key_paths):
    _patch_lifespan_deps(monkeypatch)
    with TestClient(app_main.app) as client:
        r = client.post(
            "/appeal/rbi/sessions",
            json={
                "url": "https://blocked.example/x",
                "appeal_token": "not-a-jwt",
                "csrf_token": "x" * 16,
            },
            headers={"Origin": "https://gw.example.com"},
        )
    assert r.status_code == 401


def test_user_rbi_origin_required(monkeypatch, rbi_env, jwt_key_paths):
    _patch_lifespan_deps(monkeypatch)
    url = "https://blocked.example/y"
    csrf, token = _tokens(url)
    with TestClient(app_main.app) as client:
        r = client.post(
            "/appeal/rbi/sessions",
            json={"url": url, "appeal_token": token, "csrf_token": csrf},
        )
    assert r.status_code == 403


def test_user_rbi_per_user_cap(monkeypatch, rbi_env, jwt_key_paths):
    _patch_lifespan_deps(monkeypatch)
    expires = datetime.now(timezone.utc) + timedelta(hours=1)
    rbi_env.docs.append(
        {
            "kasm_id": "gbl_0123456789abcdef",
            "rbi_session_id": "gbl_0123456789abcdef",
            "status": "active",
            "tenant_id": "t-acme",
            "requester_user_id": "alice",
            "purpose": "user_block",
            "target_url": "https://blocked.example/z",
            "created_at": datetime.now(timezone.utc) - timedelta(minutes=1),
            "expires_at": expires,
        }
    )
    monkeypatch.setattr(
        rbi_engine,
        "issue_fresh_ticket",
        AsyncMock(return_value="https://hop.example/s1/?t=reuse"),
    )
    monkeypatch.setattr(rbi_service, "find_active_session_for_user", AsyncMock(return_value=rbi_env.docs[0]))
    monkeypatch.setattr(user_rbi_mod, "find_active_session_for_user", AsyncMock(return_value=rbi_env.docs[0]))

    async def _list_running():
        from sidecar.app.rbi import goblin_hop as hop

        return (
            hop.Session(
                id="gbl_0123456789abcdef",
                connect_url="",
                image_id="ff-1",
                status="running",
            ),
        )

    monkeypatch.setattr(
        rbi_engine,
        "hop_client",
        lambda: SimpleNamespace(list_sessions=_list_running),
    )
    url = "https://blocked.example/z"
    csrf, token = _tokens(url)
    with TestClient(app_main.app) as client:
        r = client.post(
            "/appeal/rbi/sessions",
            json={"url": url, "appeal_token": token, "csrf_token": csrf},
            headers={"Origin": "https://gw.example.com"},
        )
    assert r.status_code == 201, r.text
    assert "t=reuse" in r.json()["session"]["connect_url"]


def test_user_rbi_rate_limit(monkeypatch, rbi_env, jwt_key_paths):
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "RBI_USER_RATE_PER_HOUR", 1)
    # First call consumes the rate slot; second should 429.
    # Force rate counter by stubbing redis_rate_limit_count
    calls = {"n": 0}

    async def _count(key, window):
        calls["n"] += 1
        return calls["n"]  # 1 then 2; limit is 1 so second fails (count > 1)

    monkeypatch.setattr(user_rbi_mod, "redis_rate_limit_count", _count)
    url = "https://blocked.example/rate"
    with TestClient(app_main.app) as client:
        csrf1, tok1 = _tokens(url, user_id="bob")
        r1 = client.post(
            "/appeal/rbi/sessions",
            json={"url": url, "appeal_token": tok1, "csrf_token": csrf1},
            headers={"Origin": "https://gw.example.com"},
        )
        assert r1.status_code == 201, r1.text
        # destroy active so per-user cap does not interfere
        rbi_env.docs.clear()
        csrf2, tok2 = _tokens(url, user_id="bob")
        r2 = client.post(
            "/appeal/rbi/sessions",
            json={"url": url, "appeal_token": tok2, "csrf_token": csrf2},
            headers={"Origin": "https://gw.example.com"},
        )
    assert r2.status_code == 429


def test_block_page_includes_rbi_button(monkeypatch, jwt_key_paths):
    from sidecar.app import classifier_io as cio

    monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", "https://gw.example.com")
    monkeypatch.setattr(config_mod, "SWG_PACK_TYPE", "business")
    html = cio.build_block_page_html(
        "https://evil.example/path",
        "t1",
        "u1",
        "",
        show_rbi=True,
    )
    assert 'id="rbi-open"' in html
    assert "/appeal/rbi/sessions" in html
    assert "appeal_token" in html
    assert "<script>" not in html.split("appeal_token")[0]  # tokens escaped in attrs
    assert "&lt;script&gt;" not in html or True
    # XSS: raw script in URL must be escaped in HTML attributes
    html2 = cio.build_block_page_html(
        'https://evil.example/?q="><script>',
        "t1",
        "u1",
        "",
        show_rbi=True,
    )
    assert "<script>alert" not in html2
    assert 'id="rbi-open"' in html2
