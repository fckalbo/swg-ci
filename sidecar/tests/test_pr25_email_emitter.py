"""PR25: external email.link emitter — status, accept, idempotent ingest."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.integrations import email_emitter
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


@pytest.fixture
def redis_ff(monkeypatch: pytest.MonkeyPatch):
    _patch_lifespan_deps(monkeypatch)
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(config_mod, "FF_EMAIL_LINK_EMITTER", True)
    monkeypatch.setattr(config_mod, "FF_CORRELATOR_ENABLED", True)
    _audit_setup(monkeypatch)
    return redis


def test_mail_module_off_when_ff_off_and_no_engine(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """No mail engine and no emitter: the mail module is off and the page API refuses."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(config_mod, "FF_EMAIL_LINK_EMITTER", False)
    monkeypatch.delenv("FF_EMAIL_LINK_EMITTER", raising=False)
    monkeypatch.delenv("MAIL_ENGINE_URL", raising=False)
    monkeypatch.delenv("SWG_MODULES_ENABLED", raising=False)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/integrations/email", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 409
    assert r.json()["detail"]["code"] == "module_off"


def test_status_not_configured_when_mail_on(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(config_mod, "FF_EMAIL_LINK_EMITTER", False)
    monkeypatch.setenv("SWG_MODULES_ENABLED", "core,mail")
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/integrations/email", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "not_configured"
    assert body["configured"] is False
    assert body["claims"]["mail_gateway"] is False
    assert body["claims"]["on_box_mail_server"] is False
    assert "mail gateway" in body["honesty"].lower() or "mailer" in body["honesty"].lower()


def test_accept_and_ingest_dedupe(redis_ff, monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])

    # Avoid real Mongo/stream — stub upsert + emit
    monkeypatch.setattr(
        email_emitter.corr_events,
        "emit_event",
        AsyncMock(return_value="trace-pr25"),
    )
    case_doc = {
        "_id": "case-pr25",
        "tenant_id": "global",
        "trace_id": "trace-pr25",
        "status": "open",
        "email_refs": [
            {
                "email_id": "eid-1",
                "message_id": "<eid-1@lab>",
                "kind": "email.link",
                "host": "phish.example.lab",
            }
        ],
        "timeline": [],
        "hosts": ["phish.example.lab"],
        "sources": ["email"],
    }

    async def _upsert(evt):
        return case_doc

    async def _get_by_trace(tenant, tid):
        return case_doc

    monkeypatch.setattr(email_emitter.corr_store, "upsert_from_event", _upsert)
    monkeypatch.setattr(email_emitter.corr_store, "get_by_trace", _get_by_trace)
    monkeypatch.setattr(
        email_emitter.corr_store,
        "serialize_case",
        lambda doc: {
            "case_id": "case-pr25",
            "email_refs": doc.get("email_refs") or [],
            "trace_id": doc.get("trace_id"),
        },
    )

    with TestClient(app_main.app) as client:
        st = client.get("/admin/integrations/email", headers={"Authorization": f"Bearer {tok}"})
        assert st.json()["status"] == "not_configured"

        acc = client.post(
            "/admin/integrations/email/accept",
            json={"source_label": "lab-mailer", "rotate_token": True},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert acc.status_code == 200, acc.text
        assert acc.json()["configured"] is True
        assert acc.json()["status"] == "active"
        emitter_token = acc.json().get("emitter_token")
        assert emitter_token

        body = {
            "email_id": "eid-1",
            "message_id": "<eid-1@lab>",
            "subject": "click",
            "link_url": "https://phish.example.lab/lure",
            "host": "phish.example.lab",
            "person": "CORP/Administrator",
        }
        r1 = client.post(
            "/api/v1/integrations/email/link",
            json=body,
            headers={"X-SWG-Email-Emitter-Token": emitter_token},
        )
        assert r1.status_code == 200, r1.text
        assert r1.json()["ok"] is True
        assert r1.json()["case"]["email_refs"]

        r2 = client.post(
            "/api/v1/integrations/email/link",
            json=body,
            headers={"X-SWG-Email-Emitter-Token": emitter_token},
        )
        assert r2.status_code == 409
        assert r2.json()["detail"]["error"] == "duplicate_email_id"


def test_ingest_rejected_when_not_configured(redis_ff, monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        r = client.post(
            "/api/v1/integrations/email/link",
            json={"email_id": "x", "host": "evil.example"},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 503
    assert r.json()["detail"]["error"] == "not_configured"


@pytest.mark.asyncio
async def test_mail_link_classify_uses_the_phish_check(redis_ff, monkeypatch: pytest.MonkeyPatch) -> None:
    """rc18: classify_url looked for phish functions that do not exist, so every link
    was "miss". A local trap host and a threat-intel domain must come back "warn",
    even with the browsing warn page off."""
    monkeypatch.setattr(config_mod, "FF_PHISH_WARN_ENABLED", False)
    await email_emitter.accept_source(operator="t", source_label="mailer")
    out = await email_emitter.classify_url(url="http://trap.example/login")
    assert out["verdict"] == "warn", out
    await redis_ff.set("ioc:domain:attacker:evil-feed.test", "1")
    out = await email_emitter.classify_url(url="https://evil-feed.test/pay")
    assert out["verdict"] == "warn", out
    out = await email_emitter.classify_url(url="https://example.com/invoice")
    assert out["verdict"] == "miss", out
