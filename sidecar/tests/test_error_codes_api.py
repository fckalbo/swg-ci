"""GET /admin/error-codes RBAC and filters."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.tests.conftest import RSA_PUBLIC_KEY_PATH, mint_rs256_token
from sidecar.tests.test_logs_api import _FakeRedis, _patch_lifespan_deps


def _mint(monkeypatch, tmp_path, roles: list[str]) -> str:
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "public.pem"))
    (tmp_path / "public.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    auth_mod._read_jwt_public_pem.cache_clear()
    return mint_rs256_token(roles=roles)


@pytest.fixture(autouse=True)
def _stub_lifespan(monkeypatch):
    _patch_lifespan_deps(monkeypatch)
    fake_redis = _FakeRedis()
    monkeypatch.setattr(app_main.database, "redis_client", fake_redis)
    monkeypatch.setattr(app_main.database, "shutdown_event", AsyncMock())
    monkeypatch.setattr(app_main.database, "release_background_leader_lock", AsyncMock())


def test_error_codes_forbidden_without_role(monkeypatch, tmp_path):
    token = _mint(monkeypatch, tmp_path, roles=[])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/error-codes", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code in (401, 403)


def test_error_codes_list_auditor(monkeypatch, tmp_path):
    token = _mint(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/error-codes", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    body = r.json()
    assert body["version"] == 1
    assert body["count"] >= 15
    assert "identity" in body["areas"]
    item = body["items"][0]
    assert "support_detail_en" in item
    assert "message_fr" in item


def test_error_codes_filter_notification_event(monkeypatch, tmp_path):
    token = _mint(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.get(
            "/admin/error-codes",
            params={"notification_event_id": "identity.ldap_unreachable"},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert r.status_code == 200
    items = r.json()["items"]
    assert len(items) == 1
    assert items[0]["code"] == "AMS-1001"


def test_error_codes_unknown_code_404(monkeypatch, tmp_path):
    token = _mint(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.get(
            "/admin/error-codes",
            params={"code": "AMS-0000"},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert r.status_code == 404
