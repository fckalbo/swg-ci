"""PUT /admin/preferences/ssh on R1: the agent refuses modes it does not support (host agent mocked)."""

from __future__ import annotations

from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app.admin_identity import get_admin_identity
from sidecar.app.auth import Identity
from sidecar.app import preferences_ssh as mod


def _client(monkeypatch: pytest.MonkeyPatch):
    audited: list[dict] = []

    async def fake_write(coll, meta_coll, entry):
        audited.append(entry)
        return entry

    monkeypatch.setattr(mod, "write_audit_entry", fake_write)
    monkeypatch.setattr(mod.database, "admin_audit_collection", object(), raising=False)
    monkeypatch.setattr(mod.database, "admin_audit_meta_collection", object(), raising=False)
    app = FastAPI()
    app.include_router(mod.router)
    app.dependency_overrides[get_admin_identity] = lambda: Identity(
        tenant_id="global", user_id="ops", claims={}, roles=["admin"]
    )
    return TestClient(app), audited


def _agent_error(status: int, detail: str) -> httpx.HTTPStatusError:
    req = httpx.Request("PUT", "http://ai-swg-host-agent/v1/ssh/mode")
    resp = httpx.Response(status, json={"detail": detail}, request=req)
    return httpx.HTTPStatusError(str(status), request=req, response=resp)


def test_ssh_mode_refusal_is_forwarded(monkeypatch: pytest.MonkeyPatch) -> None:
    client, audited = _client(monkeypatch)
    msg = "Support access opens only with a vendor-signed bundle for this appliance."
    monkeypatch.setattr(mod, "host_agent_request", AsyncMock(side_effect=_agent_error(400, msg)))
    r = client.put("/admin/preferences/ssh", json={"mode": "breakglass", "hours": 2})
    assert r.status_code == 400
    assert r.json()["detail"] == msg
    assert audited and audited[0]["action"] == "ssh.mode"
    assert audited[0]["details"]["mode"] == "breakglass"


def test_ssh_mode_off_forwards(monkeypatch: pytest.MonkeyPatch) -> None:
    client, audited = _client(monkeypatch)
    agent = AsyncMock(return_value={"profile": "r1", "mode": "off", "open": False})
    monkeypatch.setattr(mod, "host_agent_request", agent)
    r = client.put("/admin/preferences/ssh", json={"mode": "off"})
    assert r.status_code == 200, r.text
    assert r.json()["mode"] == "off"
    assert agent.await_args.args[:2] == ("PUT", "/v1/ssh/mode")
    assert audited[0]["details"]["mode"] == "off"


def test_ssh_mode_agent_down_is_503(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _client(monkeypatch)
    monkeypatch.setattr(mod, "host_agent_request", AsyncMock(side_effect=OSError("no socket")))
    assert client.put("/admin/preferences/ssh", json={"mode": "off"}).status_code == 503


def test_ssh_password_refusal_is_forwarded(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _client(monkeypatch)
    monkeypatch.setattr(
        mod,
        "host_agent_request",
        AsyncMock(side_effect=_agent_error(400, "This appliance has no SSH password login.")),
    )
    r = client.post(
        "/admin/preferences/ssh/password",
        json={"password": "longenough1", "confirm_password": "longenough1"},
    )
    assert r.status_code == 400
    assert "no SSH password" in r.json()["detail"]


def _superadmin_client(monkeypatch: pytest.MonkeyPatch, roles: list[str]):
    client, audited = _client(monkeypatch)
    client.app.dependency_overrides[get_admin_identity] = lambda: Identity(
        tenant_id="global", user_id="ops", claims={}, roles=roles
    )
    return client, audited


_BUNDLE = '{"version":1,"appliance_id":"dep-0123456789abcdef","case_id":"SUP-42","not_after":"2026-11-25T12:00:00Z"}'


def test_ssh_bundle_forwards_and_audits(monkeypatch: pytest.MonkeyPatch) -> None:
    client, audited = _superadmin_client(monkeypatch, ["superadmin"])
    agent = AsyncMock(return_value={"profile": "r1", "mode": "breakglass", "open": True, "case_id": "SUP-42"})
    monkeypatch.setattr(mod, "host_agent_request", agent)
    r = client.post("/admin/preferences/ssh/bundle", json={"bundle": _BUNDLE, "signature": "c2ln\n"})
    assert r.status_code == 200, r.text
    assert r.json()["open"] is True
    assert agent.await_args.args[:2] == ("POST", "/v1/ssh/bundle")
    assert agent.await_args.kwargs["json"] == {"bundle": _BUNDLE, "signature": "c2ln\n"}
    assert audited[0]["action"] == "ssh.breakglass_bundle"
    assert audited[0]["details"] == {
        "case_id": "SUP-42",
        "appliance_id": "dep-0123456789abcdef",
        "not_after": "2026-11-25T12:00:00Z",
    }


def test_ssh_bundle_needs_superadmin(monkeypatch: pytest.MonkeyPatch) -> None:
    client, audited = _superadmin_client(monkeypatch, ["admin"])
    agent = AsyncMock()
    monkeypatch.setattr(mod, "host_agent_request", agent)
    r = client.post("/admin/preferences/ssh/bundle", json={"bundle": _BUNDLE, "signature": "x"})
    assert r.status_code == 403
    agent.assert_not_awaited()
    assert audited == []


def test_ssh_bundle_refusal_forwarded_and_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    client, audited = _superadmin_client(monkeypatch, ["superadmin"])
    msg = "This bundle was issued for another appliance. Send support the Appliance ID shown here."
    monkeypatch.setattr(mod, "host_agent_request", AsyncMock(side_effect=_agent_error(400, msg)))
    r = client.post("/admin/preferences/ssh/bundle", json={"bundle": "not json", "signature": "x"})
    assert r.status_code == 400
    assert r.json()["detail"] == msg
    assert audited[0]["details"] == {"parse": "invalid-json"}
    assert client.post("/admin/preferences/ssh/bundle", json={"bundle": "x" * 9000, "signature": "x"}).status_code == 422
    assert client.post("/admin/preferences/ssh/bundle", json={"bundle": _BUNDLE}).status_code == 422
