"""PR26: outbound case webhook notify — status, configure, dispatch retry."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.webhooks import notify
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


@pytest.fixture
def redis_ff(monkeypatch: pytest.MonkeyPatch):
    _patch_lifespan_deps(monkeypatch)
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(config_mod, "FF_WEBHOOK_NOTIFY", True)
    _audit_setup(monkeypatch)
    return redis


def test_status_not_configured_when_ff_off(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(config_mod, "FF_WEBHOOK_NOTIFY", False)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.get("/api/v1/security/webhooks/status", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "not_configured"
    assert body["claims"]["soar_platform"] is False
    assert body["claims"]["ticketing"] is False
    assert "SOAR platform" not in (body.get("honesty") or "") or "Not a SOAR" in (body.get("honesty") or "")


def test_configure_and_dispatch(redis_ff, monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])

    class _Resp:
        status_code = 200

    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=None)
    mock_client.post = AsyncMock(return_value=_Resp())
    # notify.httpx is the global httpx module: the app's own lifespan client is this mock too.
    mock_client.aclose = AsyncMock()
    monkeypatch.setattr(notify.httpx, "AsyncClient", MagicMock(return_value=mock_client))

    with TestClient(app_main.app) as client:
        st = client.get("/api/v1/security/webhooks/status", headers={"Authorization": f"Bearer {tok}"})
        assert st.json()["status"] == "not_configured"

        cfg = client.post(
            "/api/v1/security/webhooks/configure",
            json={"url": "http://127.0.0.1:9/hook", "enabled": True},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert cfg.status_code == 200, cfg.text
        assert cfg.json()["configured"] is True

        test = client.post(
            "/api/v1/security/webhooks/test",
            json={},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert test.status_code == 200, test.text
        assert test.json()["ok"] is True
        assert mock_client.post.await_count >= 1
