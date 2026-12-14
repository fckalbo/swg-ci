"""Phase 4 / X4: GET /admin/effective-config reports role, env flags and runtime overrides."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import effective_config, rbac
from sidecar.app.auth import Identity
from sidecar.app.licensing import clock_guard, manager
from sidecar.app.licensing.schema import LicenseContext, LicenseStatus
from sidecar.app.m3 import casb_mode
from sidecar.app.scan import runtime as scan_runtime


def _client(monkeypatch, role="auditor"):
    async def ctx(self):
        return LicenseContext(status=LicenseStatus.ACTIVE, payload=None, message="ok")

    monkeypatch.setattr(manager.LicenseManager, "get_context", ctx)
    app = FastAPI()
    app.include_router(effective_config.router)
    app.dependency_overrides[rbac.get_admin_identity] = lambda: Identity(
        tenant_id="t1", user_id="u", claims={}, roles=[role]
    )
    return TestClient(app)


def test_reports_runtime_overrides(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "SWG_SIDECAR_ROLE", "control")

    async def scan():
        return {"enabled": False, "mode": "detect_only", "source": "admin"}

    async def casb(tenant):
        return {"tenant": tenant, "mode": "enforce", "source": "tenant"}

    async def clock():
        return {"rolled_back": False, "highwater": 1}

    monkeypatch.setattr(scan_runtime, "effective", scan)
    monkeypatch.setattr(casb_mode, "get_setting", casb)
    monkeypatch.setattr(clock_guard, "clock_state", clock)
    monkeypatch.setenv("SWG_LAYOUT", "ha")
    body = _client(monkeypatch).get("/admin/effective-config").json()
    assert body["layout"] == "ha"
    assert "modules" in body and "core" in body["modules"]
    assert body["sidecar_role"] == "control"
    ro = body["runtime_overrides"]
    assert ro["file_scanning"]["enabled"] is False and ro["file_scanning"]["source"] == "admin"
    assert ro["casb_mode"] == {"tenant": "t1", "mode": "enforce", "source": "tenant"}
    assert set(ro["mail_engine"]) == {"enabled", "url_set"}
    assert ro["licence_clock"]["rolled_back"] is False


def test_store_outage_does_not_fail_page(monkeypatch: pytest.MonkeyPatch):
    async def boom(*_a, **_k):
        raise ConnectionError("redis down")

    monkeypatch.setattr(scan_runtime, "effective", boom)
    monkeypatch.setattr(casb_mode, "get_setting", boom)
    monkeypatch.setattr(clock_guard, "clock_state", boom)
    r = _client(monkeypatch).get("/admin/effective-config")
    assert r.status_code == 200
    assert r.json()["runtime_overrides"]["file_scanning"] == {"error": "ConnectionError"}


def test_needs_auditor(monkeypatch: pytest.MonkeyPatch):
    assert _client(monkeypatch, role="viewer").get("/admin/effective-config").status_code == 403
