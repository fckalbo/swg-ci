"""The AI guard gate: Community with the module on, nothing else."""

from __future__ import annotations

import pytest
from fastapi import HTTPException

from sidecar.app.ai_pack.gate import ai_guard_available, require_ai_guard
from sidecar.app.modules import registry_loader


def _force_modules(monkeypatch, pack, layout="lite", enabled=None):
    registry_loader.load_registry_raw.cache_clear()
    monkeypatch.setenv("SWG_LAYOUT", layout)
    if pack is None:
        monkeypatch.delenv("SWG_PACK", raising=False)
    else:
        monkeypatch.setenv("SWG_PACK", pack)
    if enabled is None:
        monkeypatch.delenv("SWG_MODULES_ENABLED", raising=False)
    else:
        monkeypatch.setenv("SWG_MODULES_ENABLED", ",".join(sorted(enabled)))


def test_off_by_default_in_community(monkeypatch):
    _force_modules(monkeypatch, pack="community", enabled=None)
    assert ai_guard_available() is False


def test_on_when_enabled_in_community(monkeypatch):
    _force_modules(monkeypatch, pack="community", enabled={"core", "ai_guard"})
    assert ai_guard_available() is True


def test_lite_never_has_it(monkeypatch):
    _force_modules(monkeypatch, pack="lite", enabled={"core", "ai_guard"})
    assert ai_guard_available() is False


def test_paid_layouts_do_not_have_it_yet(monkeypatch):
    for layout in ("standard", "ha"):
        _force_modules(monkeypatch, pack=None, layout=layout, enabled={"core", "ai_guard"})
        assert ai_guard_available() is False


async def test_dependency_refuses_with_409(monkeypatch):
    _force_modules(monkeypatch, pack="lite", enabled={"core", "ai_guard"})
    with pytest.raises(HTTPException) as e:
        await require_ai_guard()()
    assert e.value.status_code == 409 and e.value.detail["module"] == "ai_guard"
    assert e.value.detail["code"] == "module_off"


async def test_dependency_passes_in_community(monkeypatch):
    _force_modules(monkeypatch, pack="community", enabled={"core", "ai_guard"})
    assert await require_ai_guard()() is None


def test_gate_module_imports_only_what_it_uses():
    import ast
    from pathlib import Path

    from sidecar.app.ai_pack import gate

    tree = ast.parse(Path(gate.__file__).read_text(encoding="utf-8"))
    imported = {a.asname or a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names
                if n.module != "__future__"}
    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    assert imported - used == set(), f"unused imports in gate.py: {sorted(imported - used)}"


def _edition_client(monkeypatch, pack, enabled=None):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from sidecar.app import effective_config, rbac
    from sidecar.app.auth import Identity
    from sidecar.app.licensing import manager
    from sidecar.app.licensing.schema import LicenseContext, LicenseStatus

    async def ctx(self):
        return LicenseContext(status=LicenseStatus.MISSING, payload=None, message="none")

    monkeypatch.setattr(manager.LicenseManager, "get_context", ctx)
    _force_modules(monkeypatch, pack=pack, enabled=enabled)
    app = FastAPI()
    app.include_router(effective_config.router)
    app.dependency_overrides[rbac.get_admin_identity] = lambda: Identity(
        tenant_id="t1", user_id="u", claims={}, roles=["auditor"]
    )
    return TestClient(app)


def test_edition_reports_ai_guard_availability(monkeypatch):
    lite = _edition_client(monkeypatch, "lite").get("/admin/edition").json()
    assert lite["modules_available"] == {"ai_guard": False}
    assert lite["modules"].get("ai_guard") is not True
    community_off = _edition_client(monkeypatch, "community").get("/admin/edition").json()
    assert community_off["modules_available"] == {"ai_guard": True}
    assert community_off["modules"]["ai_guard"] is False
    community_on = _edition_client(monkeypatch, "community", {"core", "ai_guard"}).get("/admin/edition").json()
    assert community_on["modules_available"] == {"ai_guard": True}
    assert community_on["modules"]["ai_guard"] is True
