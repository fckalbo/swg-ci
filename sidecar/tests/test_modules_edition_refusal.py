"""Editions: every admin API of a module that can be off refuses with 409 module_off.

Lite has only ``core`` and ``rbi``. The Admin UI hides the pages of the other modules; the
server must refuse their APIs too, so a direct call cannot reach a module the box does not run.
Proxy data paths (``/classify``, ``POST /api/v1/policy/casb``, ``/scan/file``) stay open.
"""

from __future__ import annotations

import importlib

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app import auth, rbac
from sidecar.app.auth import Identity
from sidecar.app.licensing import manager
from sidecar.app.licensing.schema import LicenseContext, LicenseStatus
from sidecar.app.modules import registry_loader

ALL_MODULES = "core,ai-edge,ai-heavy,rbi,filescan,dlp,casb,mail,dns,ztna,onestory,soar,genai_report,obs_full"

# (module, router module path, router attribute, method, path)
GUARDED = [
    ("dlp", "sidecar.app.routes.dlp_policy_admin", "router", "GET", "/api/v1/admin/dlp/policy"),
    ("dlp", "sidecar.app.routes.dlp", "router", "GET", "/api/v1/admin/dlp/rules"),
    ("casb", "sidecar.app.m3.routes", "router", "GET", "/api/v1/security/casb/status"),
    ("casb", "sidecar.app.m3.routes", "router", "GET", "/api/v1/security/casb/rules"),
    ("casb", "sidecar.app.m3.routes", "router", "GET", "/api/v1/security/casb/access-mode"),
    ("casb", "sidecar.app.routes.shadow_it", "router", "GET", "/admin/shadow-it/ledger"),
    ("casb", "sidecar.app.saas_posture.routes", "router", "GET", "/api/v1/saas-posture/status"),
    ("mail", "sidecar.app.mail.routes", "router", "GET", "/admin/mail/status"),
    ("mail", "sidecar.app.integrations.routes", "router", "GET", "/admin/integrations/email"),
    ("mail", "sidecar.app.integrations.email_ingest_routes", "router", "GET", "/api/v1/integrations/email/status"),
    ("filescan", "sidecar.app.scan.admin_routes", "router", "GET", "/api/v1/admin/scan/status"),
    ("onestory", "sidecar.app.correlation.routes", "router", "GET", "/api/v1/cases"),
    ("onestory", "sidecar.app.correlation.routes", "router", "GET", "/api/v1/security/webhooks/status"),
    ("ai-edge", "sidecar.app.admin_models_api", "router", "GET", "/admin/models/status"),
    ("dns", "sidecar.app.dns.admin_routes", "router", "GET", "/api/v1/admin/dns/status"),
    ("dns", "sidecar.app.dns.routes", "router", "GET", "/dns/status"),
    ("ztna", "sidecar.app.ztna.routes", "router", "GET", "/api/v1/ztna/status"),
]

# Data-path or core routes that must never answer module_off, even with every optional module off.
OPEN = [
    ("sidecar.app.m3.routes", "router", "POST", "/api/v1/policy/casb", {"host": "example.com"}),
    ("sidecar.app.classifier", "router", "GET", "/classify/test-canary", None),
    ("sidecar.app.integrations.routes", "router", "GET", "/admin/integrations/log-export", None),
]


@pytest.fixture(autouse=True)
def _clear_registry_cache():
    registry_loader.load_registry.cache_clear()
    yield
    registry_loader.load_registry.cache_clear()


def _client(monkeypatch: pytest.MonkeyPatch, modules_enabled: str, mod_path: str, attr: str) -> TestClient:
    async def ctx(self):
        return LicenseContext(status=LicenseStatus.ACTIVE, payload=None, message="ok")

    monkeypatch.setattr(manager.LicenseManager, "get_context", ctx)
    monkeypatch.setenv("SWG_MODULES_ENABLED", modules_enabled)
    monkeypatch.setenv("SWG_LAYOUT", "lite")
    monkeypatch.setenv("SWG_PACK", "lite")

    app = FastAPI()
    app.include_router(getattr(importlib.import_module(mod_path), attr))
    who = Identity(tenant_id="t1", user_id="u", claims={}, roles=["superadmin"])
    app.dependency_overrides[rbac.get_admin_identity] = lambda: who
    app.dependency_overrides[auth.get_current_identity] = lambda: who
    return TestClient(app, raise_server_exceptions=False)


def _is_module_off(resp) -> bool:
    if resp.status_code != 409:
        return False
    try:
        detail = resp.json().get("detail")
    except ValueError:
        return False
    return isinstance(detail, dict) and detail.get("code") == "module_off"


@pytest.mark.parametrize("module_id,mod_path,attr,method,path", GUARDED)
def test_module_off_refuses_with_409(monkeypatch, module_id, mod_path, attr, method, path):
    client = _client(monkeypatch, "core,rbi", mod_path, attr)
    resp = client.request(method, path)
    assert resp.status_code == 409, resp.text
    assert "module_off" in resp.text
    detail = resp.json()["detail"]
    assert detail["code"] == "module_off"
    assert detail["module"] == module_id


@pytest.mark.parametrize("module_id,mod_path,attr,method,path", GUARDED)
def test_module_on_does_not_refuse(monkeypatch, module_id, mod_path, attr, method, path):
    client = _client(monkeypatch, ALL_MODULES, mod_path, attr)
    resp = client.request(method, path)
    assert not _is_module_off(resp), f"{module_id} on but {path} said {resp.status_code} {resp.text}"


@pytest.mark.parametrize("mod_path,attr,method,path,body", OPEN)
def test_data_path_and_core_stay_open(monkeypatch, mod_path, attr, method, path, body):
    client = _client(monkeypatch, "core", mod_path, attr)
    resp = client.request(method, path, json=body)
    assert not _is_module_off(resp), f"{path} said {resp.status_code} {resp.text}"
