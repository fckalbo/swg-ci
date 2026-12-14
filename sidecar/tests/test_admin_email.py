"""Admin email configuration routes."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


def test_email_config_put_and_get(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """PUT /admin/email/config persists profile in Redis."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    payload = {
        "journal_host": "192.168.123.50",
        "journal_port": 2525,
        "watch_dir": "/data/eml-inbox",
        "quarantine_dir": "/var/lib/ai-swg/quarantine",
        "smtp_enabled": True,
        "m365_tenant_id": "00000000-0000-0000-0000-000000000001",
        "m365_endpoint": "https://graph.microsoft.com",
        "google_tenant_id": "",
        "google_endpoint": "https://www.googleapis.com",
    }
    with TestClient(app_main.app) as client:
        put = client.put(
            "/admin/email/config",
            json=payload,
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert put.status_code == 200
        got = client.get("/admin/email/config", headers={"Authorization": f"Bearer {tok}"})
    assert got.status_code == 200
    body = got.json()
    assert body["journal_host"] == "192.168.123.50"
    assert body["quarantine_dir"] == "/var/lib/ai-swg/quarantine"
    stored = json.loads(rds.kv["swg:email_config"])
    assert stored["smtp_enabled"] is True


def test_email_config_rejects_relative_quarantine(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/email/config",
            json={
                "journal_host": "",
                "journal_port": 2525,
                "watch_dir": "/data/eml-inbox",
                "quarantine_dir": "relative/path",
                "smtp_enabled": False,
                "m365_tenant_id": "",
                "m365_endpoint": "https://graph.microsoft.com",
                "google_tenant_id": "",
                "google_endpoint": "https://www.googleapis.com",
            },
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 422
