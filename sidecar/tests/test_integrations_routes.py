"""Tests for admin integrations (log export) routes."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


@pytest.mark.parametrize("roles,expected", [(["admin"], 200), (["auditor"], 403)])
def test_log_export_get_rbac(
    monkeypatch: pytest.MonkeyPatch, tmp_path, roles: list[str], expected: int
) -> None:
    _patch_lifespan_deps(monkeypatch)
    redis = PolicyRedis()
    redis.kv["swg:integrations:log_export"] = json.dumps({"enabled": False, "destination_type": "none"})
    monkeypatch.setattr(database_mod, "redis_client", redis)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=roles)
    with TestClient(app_main.app) as client:
        r = client.get("/admin/integrations/log-export", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == expected


def test_log_export_put_persists(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _patch_lifespan_deps(monkeypatch)
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    body = {
        "enabled": True,
        "destination_type": "webhook",
        "webhook_url": "https://siem.example/hook",
        "format": "json",
    }
    with TestClient(app_main.app) as client:
        r = client.put("/admin/integrations/log-export", json=body, headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    assert r.json()["enabled"] is True
    raw = redis.kv.get("swg:integrations:log_export")
    assert raw
    parsed = json.loads(raw)
    # Retargeted (ruling W9-1 Q6-PINS): read through webhook_url_of(); the stored field is sealed.
    from sidecar.app.integrations.log_export import ENC_PREFIX, webhook_url_of

    assert webhook_url_of(parsed) == "https://siem.example/hook"
    assert parsed["webhook_url"] != "https://siem.example/hook", "the webhook URL is stored in clear"
    assert str(parsed["webhook_url"]).startswith(ENC_PREFIX)


def test_support_bundle_requires_consent(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/integrations/diagnostics/support-bundle",
            json={"consent": False},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 400
    with TestClient(app_main.app) as client:
        r2 = client.post(
            "/admin/integrations/diagnostics/support-bundle",
            json={"consent": True},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r2.status_code == 200
    assert r2.headers.get("content-type", "").startswith("application/gzip")
