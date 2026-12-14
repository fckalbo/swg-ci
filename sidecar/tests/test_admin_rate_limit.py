"""Admin write rate limiting (H4-14)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_rate_limit as rl_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


def test_admin_write_rate_limit_returns_429(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Repeated admin writes beyond limit return HTTP 429."""
    _patch_lifespan_deps(monkeypatch)
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(rl_mod, "ADMIN_WRITE_LIMIT_PER_MIN", 2)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], tenant_id="global", sub="editor1")

    with TestClient(app_main.app) as client:
        headers = {"Authorization": f"Bearer {tok}"}
        r1 = client.post("/admin/blocklist/add", json={"domain": "a.example"}, headers=headers)
        r2 = client.post("/admin/blocklist/add", json={"domain": "b.example"}, headers=headers)
        r3 = client.post("/admin/blocklist/add", json={"domain": "c.example"}, headers=headers)

    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r3.status_code == 429
    assert "rate limit" in r3.json()["detail"].lower()
