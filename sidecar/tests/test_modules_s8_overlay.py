"""S8 runtime env overlay: layout-default deploy must not 409 mail when MAIL_ENGINE_URL is set."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import rbac
from sidecar.app.auth import Identity
from sidecar.app.licensing import manager
from sidecar.app.licensing.schema import LicenseContext, LicenseStatus
from sidecar.app.modules import registry_loader
from sidecar.app.modules.registry_loader import enabled_ids_from_env


@pytest.fixture(autouse=True)
def _clear_registry_cache():
    registry_loader.load_registry.cache_clear()
    yield
    registry_loader.load_registry.cache_clear()


def test_empty_swg_modules_enabled_means_layout_defaults(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("SWG_MODULES_ENABLED", raising=False)
    assert enabled_ids_from_env() is None
    monkeypatch.setenv("SWG_MODULES_ENABLED", "")
    assert enabled_ids_from_env() is None
    monkeypatch.setenv("SWG_MODULES_ENABLED", "core")
    assert enabled_ids_from_env() == {"core"}


def test_mail_status_not_409_when_mail_engine_url_set_and_modules_unset(
    monkeypatch: pytest.MonkeyPatch,
):
    async def ctx(self):
        return LicenseContext(status=LicenseStatus.ACTIVE, payload=None, message="ok")

    monkeypatch.setattr(manager.LicenseManager, "get_context", ctx)
    monkeypatch.delenv("SWG_MODULES_ENABLED", raising=False)
    monkeypatch.setenv("SWG_LAYOUT", "ha")
    monkeypatch.setenv("MAIL_ENGINE_URL", "http://mail-engine:8000")

    from sidecar.app.mail.routes import router as mail_router

    app = FastAPI()
    app.include_router(mail_router)
    app.dependency_overrides[rbac.get_admin_identity] = lambda: Identity(
        tenant_id="t1", user_id="u", claims={}, roles=["admin"]
    )
    r = TestClient(app).get("/admin/mail/status")
    assert r.status_code != 409
    assert r.status_code != 500
