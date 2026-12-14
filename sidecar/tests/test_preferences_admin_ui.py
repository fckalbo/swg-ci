"""GET/PUT /admin/preferences/admin-ui (host-agent mocked, no live stack)."""

from __future__ import annotations

from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app.admin_identity import get_admin_identity
from sidecar.app.auth import Identity
from sidecar.app import preferences_admin_ui as mod


def _client(monkeypatch: pytest.MonkeyPatch, *, role: str = "admin"):
    audited: list[dict] = []

    async def fake_audit(*_args, **kwargs):
        audited.append(kwargs if kwargs else {"args": _args})

    async def fake_write(coll, meta_coll, entry):
        audited.append(entry)
        return entry

    monkeypatch.setattr(mod, "write_audit_entry", fake_write)
    monkeypatch.setattr(mod.database, "admin_audit_collection", object(), raising=False)
    monkeypatch.setattr(mod.database, "admin_audit_meta_collection", object(), raising=False)

    app = FastAPI()
    app.include_router(mod.router)
    app.dependency_overrides[get_admin_identity] = lambda: Identity(
        tenant_id="global", user_id="ops", claims={}, roles=[role]
    )
    return TestClient(app), audited


def test_get_admin_ui_status(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _client(monkeypatch)
    monkeypatch.setattr(
        mod,
        "host_agent_request",
        AsyncMock(
            return_value={
                "scheme": "http",
                "https_serving": False,
                "cert": {"present": False, "source": "missing", "days_left": None},
            }
        ),
    )
    r = client.get("/admin/preferences/admin-ui")
    assert r.status_code == 200
    assert r.json()["scheme"] == "http"


def test_put_https_audits_and_forwards(monkeypatch: pytest.MonkeyPatch) -> None:
    client, audited = _client(monkeypatch)
    monkeypatch.setattr(
        mod,
        "host_agent_request",
        AsyncMock(
            return_value={
                "ok": True,
                "scheme": "https",
                "https_serving": True,
                "https_url": "https://192.0.2.10:8443/",
            }
        ),
    )
    r = client.put("/admin/preferences/admin-ui", json={"scheme": "https", "confirm": True})
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True
    assert audited and audited[0]["action"] == "admin_ui.scheme"
    assert audited[0]["details"]["scheme"] == "https"


def test_put_hatch_hours_bounds(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _client(monkeypatch)
    too_short = client.put("/admin/preferences/admin-ui", json={"hatch_hours": 0.1})
    assert too_short.status_code == 422
    too_long = client.put("/admin/preferences/admin-ui", json={"hatch_hours": 48})
    assert too_long.status_code == 422


def test_put_propagates_host_agent_400(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _client(monkeypatch)
    req = httpx.Request("PUT", "http://ai-swg-host-agent/v1/admin-ui/scheme")
    resp = httpx.Response(400, json={"detail": "HTTP is a timed hatch"}, request=req)

    async def _boom(*_a, **_k):
        raise httpx.HTTPStatusError("400", request=req, response=resp)

    monkeypatch.setattr(mod, "host_agent_request", _boom)
    r = client.put("/admin/preferences/admin-ui", json={"scheme": "http", "confirm": True})
    assert r.status_code == 400
    assert "hatch" in r.json()["detail"]


def test_non_admin_forbidden(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _client(monkeypatch, role="auditor")
    assert client.get("/admin/preferences/admin-ui").status_code == 403
    assert client.put("/admin/preferences/admin-ui", json={"scheme": "https", "confirm": True}).status_code == 403


def _agent_400(detail: str) -> httpx.HTTPStatusError:
    req = httpx.Request("PUT", "http://ai-swg-host-agent/v1/admin-ui/name")
    resp = httpx.Response(400, json={"detail": detail}, request=req)
    return httpx.HTTPStatusError("400", request=req, response=resp)


def test_put_name_requires_superadmin(monkeypatch: pytest.MonkeyPatch) -> None:
    client, audited = _client(monkeypatch, role="admin")
    agent = AsyncMock(return_value={})
    monkeypatch.setattr(mod, "host_agent_request", agent)
    r = client.put("/admin/preferences/admin-ui/name", json={"name": "swg"})
    assert r.status_code == 403
    agent.assert_not_called()
    assert not audited


def test_put_name_audits_and_forwards(monkeypatch: pytest.MonkeyPatch) -> None:
    client, audited = _client(monkeypatch, role="superadmin")
    agent = AsyncMock(
        return_value={"accepted": True, "changed": True, "admin_name": "swg", "https_url": "https://swg:8443/"}
    )
    monkeypatch.setattr(mod, "host_agent_request", agent)
    r = client.put("/admin/preferences/admin-ui/name", json={"name": "swg"})
    assert r.status_code == 200, r.text
    assert r.json()["https_url"] == "https://swg:8443/"
    agent.assert_awaited_once()
    assert agent.await_args.args[:2] == ("PUT", "/v1/admin-ui/name")
    assert agent.await_args.kwargs["json"] == {"name": "swg"}
    assert audited and audited[0]["action"] == "admin_ui.name"
    assert audited[0]["details"] == {"name": "swg"}


def test_put_name_clear_and_invalid(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _client(monkeypatch, role="superadmin")
    agent = AsyncMock(return_value={"accepted": True, "admin_name": ""})
    monkeypatch.setattr(mod, "host_agent_request", agent)
    assert client.put("/admin/preferences/admin-ui/name", json={"name": ""}).status_code == 200
    assert agent.await_args.kwargs["json"] == {"name": ""}
    # Characters outside a host name never reach the agent.
    agent.reset_mock()
    assert client.put("/admin/preferences/admin-ui/name", json={"name": "a b"}).status_code == 422
    assert client.put("/admin/preferences/admin-ui/name", json={"name": "x" * 254}).status_code == 422
    agent.assert_not_called()


def test_put_name_forwards_agent_400(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _client(monkeypatch, role="superadmin")
    monkeypatch.setattr(mod, "host_agent_request", AsyncMock(side_effect=_agent_400("Admin UI name must look like swg")))
    r = client.put("/admin/preferences/admin-ui/name", json={"name": "-bad"})
    assert r.status_code == 400
    assert r.json()["detail"] == "Admin UI name must look like swg"


def test_put_name_agent_down_is_503(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _client(monkeypatch, role="superadmin")
    monkeypatch.setattr(mod, "host_agent_request", AsyncMock(side_effect=OSError("no socket")))
    r = client.put("/admin/preferences/admin-ui/name", json={"name": "swg"})
    assert r.status_code == 503
