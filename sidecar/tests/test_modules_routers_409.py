"""Mount real admin routers; module off → 409 module_off, never 500."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app import rbac
from sidecar.app.auth import Identity
from sidecar.app.licensing import manager
from sidecar.app.licensing.schema import LicenseContext, LicenseStatus
from sidecar.app.modules import registry_loader


@pytest.fixture(autouse=True)
def _clear_registry_cache():
    registry_loader.load_registry.cache_clear()
    yield
    registry_loader.load_registry.cache_clear()


def _client(
    monkeypatch: pytest.MonkeyPatch,
    *,
    role: str,
    modules_enabled: str,
    layout: str = "ha",
    import_router_fn,
):
    async def ctx(self):
        return LicenseContext(status=LicenseStatus.ACTIVE, payload=None, message="ok")

    monkeypatch.setattr(manager.LicenseManager, "get_context", ctx)
    monkeypatch.setenv("SWG_MODULES_ENABLED", modules_enabled)
    monkeypatch.setenv("SWG_LAYOUT", layout)

    app = FastAPI()
    app.include_router(import_router_fn())
    app.dependency_overrides[rbac.get_admin_identity] = lambda: Identity(
        tenant_id="t1", user_id="u", claims={}, roles=[role]
    )
    return TestClient(app)


def _assert_module_off(r: TestClient, path: str):
    resp = r.get(path)
    assert resp.status_code == 409, resp.text
    detail = resp.json()["detail"]
    assert detail["code"] == "module_off"
    assert "state" in detail


@pytest.mark.parametrize(
    "role,path,loader",
    [
        (
            "auditor",
            "/api/v1/admin/dns/status",
            lambda: __import__("sidecar.app.dns.admin_routes", fromlist=["router"]).router,
        ),
        ("admin", "/admin/mail/status", lambda: __import__("sidecar.app.mail.routes", fromlist=["router"]).router),
        (
            "auditor",
            "/api/v1/admin/scan/status",
            lambda: __import__("sidecar.app.scan.admin_routes", fromlist=["router"]).router,
        ),
    ],
)
def test_module_core_only_returns_409(monkeypatch: pytest.MonkeyPatch, role, path, loader):
    client = _client(monkeypatch, role=role, modules_enabled="core", import_router_fn=loader)
    _assert_module_off(client, path)


@pytest.mark.parametrize("module_id", ["rbi", "dlp"])
def test_module_core_only_returns_409_gate(monkeypatch: pytest.MonkeyPatch, module_id: str):
    from sidecar.app.modules import require_module

    monkeypatch.setenv("SWG_MODULES_ENABLED", "core")
    monkeypatch.setenv("SWG_LAYOUT", "ha")
    app = FastAPI()

    @app.get(f"/probe/{module_id}", dependencies=[require_module(module_id)])
    def _probe():
        return {"ok": True}

    client = TestClient(app)
    _assert_module_off(client, f"/probe/{module_id}")


def test_registry_missing_effective_config(monkeypatch: pytest.MonkeyPatch):
    from pathlib import Path

    from sidecar.app.modules.effective import effective_modules_snapshot

    registry_loader.load_registry.cache_clear()
    monkeypatch.setattr(registry_loader, "_candidate_paths", lambda: [Path("/nonexistent/registry.yaml")])
    registry_loader.load_registry.cache_clear()

    import asyncio

    snap = asyncio.run(effective_modules_snapshot())
    assert snap["registry_state"] == "registry_missing"
    assert snap["modules"]["_registry"]["state"] == "registry_missing"
