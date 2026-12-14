"""Tests for admin blocklist feed refresh job routes."""

from __future__ import annotations

import time
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin as admin_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


def test_blocklist_feed_refresh_job_completes(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify blocklist feed refresh job completes."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(app_main.whitelist_local, "bootstrap_from_config", AsyncMock())
    monkeypatch.setattr(app_main.whitelist_local, "start_background_tasks", MagicMock())
    monkeypatch.setattr(app_main.whitelist_local, "shutdown_background_tasks", AsyncMock())
    monkeypatch.setattr(app_main.blocklist_local, "bootstrap_from_config", AsyncMock())
    monkeypatch.setattr(app_main.blocklist_local, "start_background_tasks", MagicMock())
    monkeypatch.setattr(app_main.blocklist_local, "shutdown_background_tasks", AsyncMock())
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(database_mod, "release_background_leader_lock", AsyncMock())
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(admin_mod, "run_domain_blocklist_feed_once", AsyncMock(return_value=7))
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor", "auditor"], tenant_id="global")

    with TestClient(app_main.app) as client:
        r = client.post("/admin/blocklist/feed/refresh", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    job_id = r.json()["job_id"]
    time.sleep(0.35)
    with TestClient(app_main.app) as client:
        g = client.get(f"/admin/blocklist/feed/jobs/{job_id}", headers={"Authorization": f"Bearer {tok}"})
    assert g.status_code == 200
    body = g.json()
    assert body["status"] == "done"
    assert body.get("domains_merged") == 7
