"""GET /admin/edition: the Admin UI hides pages by these module flags (plan WP1/WP4)."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app import effective_config, rbac
from sidecar.app.auth import Identity
from sidecar.app.licensing import manager
from sidecar.app.licensing.schema import LicenseContext, LicenseStatus


def _client(monkeypatch, pack: str) -> TestClient:
    async def ctx(self):
        return LicenseContext(status=LicenseStatus.MISSING, payload=None, message="none")

    monkeypatch.setattr(manager.LicenseManager, "get_context", ctx)
    monkeypatch.delenv("SWG_MODULES_ENABLED", raising=False)
    monkeypatch.delenv("MAIL_ENGINE_URL", raising=False)
    monkeypatch.delenv("DLP_EVIDENCE_MINIO_ENDPOINT", raising=False)
    monkeypatch.setenv("SWG_LAYOUT", "lite")
    monkeypatch.setenv("SWG_PACK", pack)
    app = FastAPI()
    app.include_router(effective_config.router)
    app.dependency_overrides[rbac.get_admin_identity] = lambda: Identity(
        tenant_id="t1", user_id="u", claims={}, roles=["auditor"]
    )
    return TestClient(app)


def test_lite_edition_has_core_and_rbi_only(monkeypatch: pytest.MonkeyPatch):
    body = _client(monkeypatch, "lite").get("/admin/edition").json()
    assert body["edition"] == "lite" and body["name"] == "Amastan Lite"
    mods = body["modules"]
    assert mods["core"] and mods["rbi"]
    for off in ("dlp", "mail", "casb", "filescan", "dns", "ztna", "onestory"):
        assert not mods[off], f"{off} must be off on Lite"


def test_community_edition_has_the_security_modules(monkeypatch: pytest.MonkeyPatch):
    body = _client(monkeypatch, "community").get("/admin/edition").json()
    assert body["edition"] == "community" and body["name"] == "Amastan Community"
    mods = body["modules"]
    for on in ("core", "rbi", "ai-edge", "filescan", "onestory"):
        assert mods[on], f"{on} must be on on Community"
    for off in ("dns", "ztna", "ai-heavy"):
        assert not mods[off], f"{off} must be off on Community"


def test_community_dlp_is_detect_and_alert_only_without_evidence_store(monkeypatch: pytest.MonkeyPatch):
    """D4: no MinIO on the appliance → no evidence copies; the UI must not offer them."""
    body = _client(monkeypatch, "community").get("/admin/edition").json()
    assert body["edition"] == "community"
    assert body["dlp_evidence"] is False


def test_dlp_evidence_true_when_evidence_store_is_configured(monkeypatch: pytest.MonkeyPatch):
    client = _client(monkeypatch, "community")
    monkeypatch.setenv("DLP_EVIDENCE_MINIO_ENDPOINT", "http://minio:9000")
    body = client.get("/admin/edition").json()
    assert body["dlp_evidence"] is True
