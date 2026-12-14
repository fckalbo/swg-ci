"""Tests for admin_whitelist bulk / Tranco job routes."""

from __future__ import annotations

import io
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_whitelist as admin_whitelist_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import whitelist_manager as whitelist_manager_mod
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


def _whitelist_lifespan_extras(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(app_main.whitelist_local, "bootstrap_from_config", AsyncMock())
    monkeypatch.setattr(app_main.whitelist_local, "start_background_tasks", MagicMock())
    monkeypatch.setattr(app_main.whitelist_local, "shutdown_background_tasks", AsyncMock())
    monkeypatch.setattr(database_mod, "release_background_leader_lock", AsyncMock())


def test_tranco_refresh_job_completes(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify tranco refresh job completes."""
    _patch_lifespan_deps(monkeypatch)
    _whitelist_lifespan_extras(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(whitelist_manager_mod, "run_tranco_refresh_to_redis", AsyncMock(return_value=11))
    monkeypatch.setattr(admin_whitelist_mod.whitelist_local, "refresh_tenant_from_redis", AsyncMock())
    monkeypatch.setattr(admin_whitelist_mod.whitelist_local, "publish_reload", AsyncMock())
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], tenant_id="global")

    with TestClient(app_main.app) as client:
        r = client.post("/admin/whitelist/tranco/refresh", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    job_id = r.json()["job_id"]
    import time

    time.sleep(0.35)
    with TestClient(app_main.app) as client:
        g = client.get(f"/admin/whitelist/jobs/{job_id}", headers={"Authorization": f"Bearer {tok}"})
    assert g.status_code == 200
    body = g.json()
    assert body["status"] == "done"
    assert body.get("domains_merged") == 11


def test_upload_job_completes(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Verify upload job completes."""
    _patch_lifespan_deps(monkeypatch)
    _whitelist_lifespan_extras(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(whitelist_manager_mod, "merge_domain_lines_into_redis", AsyncMock(return_value=2))
    monkeypatch.setattr(admin_whitelist_mod.whitelist_local, "refresh_tenant_from_redis", AsyncMock())
    monkeypatch.setattr(admin_whitelist_mod.whitelist_local, "publish_reload", AsyncMock())
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], tenant_id="global")

    buf = io.BytesIO(b"one.example\n#c\ntwo.example\n")
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/whitelist/upload",
            headers={"Authorization": f"Bearer {tok}"},
            files={"file": ("domains.txt", buf, "text/plain")},
        )
    assert r.status_code == 200
    job_id = r.json()["job_id"]
    import time

    time.sleep(0.25)
    with TestClient(app_main.app) as client:
        g = client.get(f"/admin/whitelist/jobs/{job_id}", headers={"Authorization": f"Bearer {tok}"})
    assert g.status_code == 200
    assert g.json()["status"] == "done"


def test_whitelist_manager_parse_line() -> None:
    """Verify whitelist manager parse line."""
    assert whitelist_manager_mod.parse_domain_line("42,example.com") == "example.com"
    assert whitelist_manager_mod.parse_domain_line("  DNS.COM ") == "dns.com"
    assert whitelist_manager_mod.parse_domain_line("") is None
    assert whitelist_manager_mod.parse_hosts_line("0.0.0.0 evil.com") == "evil.com"
    assert whitelist_manager_mod.parse_hosts_line("127.0.0.1 localhost") is None
