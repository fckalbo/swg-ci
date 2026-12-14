"""Phase B: modules registry, effective-config, and 409 module_off."""

from __future__ import annotations

import os

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import effective_config, rbac
from sidecar.app.auth import Identity
from sidecar.app.licensing import manager
from sidecar.app.licensing.schema import LicenseContext, LicenseStatus
from sidecar.app.modules import registry_loader
from sidecar.app.modules.effective import module_enabled, module_states


@pytest.fixture(autouse=True)
def _clear_registry_cache():
    registry_loader.load_registry.cache_clear()
    registry_loader.load_registry_raw.cache_clear()
    registry_loader.load_pack_defaults.cache_clear()
    yield
    registry_loader.load_registry.cache_clear()
    registry_loader.load_registry_raw.cache_clear()
    registry_loader.load_pack_defaults.cache_clear()


def test_ha_defaults_enable_ai_and_obs(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("SWG_MODULES_ENABLED", raising=False)
    monkeypatch.setenv("SWG_LAYOUT", "ha")
    assert module_enabled("ai-edge")
    assert module_enabled("ai-heavy")
    assert module_enabled("obs_full")
    states = module_states(enabled_features=set())
    assert states["rbi"]["state"] == "on"
    assert states["ai-edge"]["state"] == "on"


def test_lite_defaults_not_in_layout_for_obs(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("SWG_MODULES_ENABLED", raising=False)
    monkeypatch.setenv("SWG_LAYOUT", "lite")
    states = module_states(enabled_features=set())
    assert states["obs_full"]["state"] == "not_in_layout"
    # Founder 2026-11-17: Lite ships the remote browser on (pack_defaults.lite.rbi).
    assert states["rbi"]["state"] == "on"
    # Founder 2026-11-22 (plan D1): Lite has no AI; rules decide.
    assert not module_enabled("ai-edge")


def test_modules_csv_override(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SWG_MODULES_ENABLED", "core,dns")
    monkeypatch.setenv("SWG_LAYOUT", "ha")
    assert module_enabled("dns")
    assert not module_enabled("ai-edge")


def _effective_client(monkeypatch):
    async def ctx(self):
        return LicenseContext(status=LicenseStatus.ACTIVE, payload=None, message="ok")

    monkeypatch.setattr(manager.LicenseManager, "get_context", ctx)
    app = FastAPI()
    app.include_router(effective_config.router)
    app.dependency_overrides[rbac.get_admin_identity] = lambda: Identity(
        tenant_id="t1", user_id="u", claims={}, roles=["auditor"]
    )
    return TestClient(app)


def test_effective_config_includes_modules(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SWG_LAYOUT", "standard")
    body = _effective_client(monkeypatch).get("/admin/effective-config").json()
    assert body["layout"] == "standard"
    mods = body["modules"]
    assert "ai-edge" in mods and "ram_mib" in mods["ai-edge"]
    assert mods["core"]["state"] == "on"


def test_module_off_409_not_500(monkeypatch: pytest.MonkeyPatch):
    from sidecar.app.modules import require_module

    monkeypatch.setenv("SWG_MODULES_ENABLED", "core")
    monkeypatch.setenv("SWG_LAYOUT", "ha")
    app = FastAPI()

    @app.get("/admin/rbi/status", dependencies=[require_module("rbi")])
    def _rbi_probe():
        return {"available": True}

    client = TestClient(app)
    r = client.get("/admin/rbi/status")
    assert r.status_code == 409
    detail = r.json()["detail"]
    assert detail["code"] == "module_off"
    assert detail["module"] == "rbi"
    assert detail["state"] in ("off", "not_in_layout")


def test_core_only_disables_ai_for_health_gate(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SWG_MODULES_ENABLED", "core")
    monkeypatch.setenv("SWG_LAYOUT", "ha")
    assert not module_enabled("ai-edge")
