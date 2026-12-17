"""W4-U round 3 (CTO ruling): mutating update routes need an interactive console session.

A superadmin API token is refused on upload / verify / start / rollback before the
host agent is reached and before any audit row; GET /api/update/status stays
token-readable. The same superadmin signed in interactively is accepted.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import host_agent_client
from sidecar.app import main as app_main
from sidecar.app import update_api as update_mod
from sidecar.app.api_tokens import path_requires_interactive_session
from sidecar.app.licensing.schema import LicenseContext, LicenseStatus
from sidecar.app.totp_auth import totp_at
from sidecar.tests.fake_admin_users import account, cookie_header, login, session_env
from sidecar.tests.test_api_tokens import FakeApiTokens
from sidecar.tests.test_update_api_w4u import _Meta
from sidecar.tests.test_update_upload_w4u_r3 import UPLOAD_ID, _FakeAgent, _good, _tar

SECRET = "JBSWY3DPEHPK3PXP"
MUTATING = ("/api/update/upload", "/api/update/verify", "/api/update/start", "/api/update/rollback")


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setattr(config_mod, "ADMIN_TWO_STEP_SIGNIN", True)
    _redis, _users, audit, _inbox = session_env(
        monkeypatch, tmp_path, [account("root", ["superadmin"], totp_secret=SECRET)]
    )
    store = FakeApiTokens()
    monkeypatch.setattr(
        database_mod,
        "authenticated_collection",
        lambda name: store if name == "api_tokens" else None,
    )
    # Update pre-checks green (the gate under test is authentication, not the pre-checks).
    monkeypatch.setattr(database_mod, "backups_meta_collection", _Meta(datetime.now(timezone.utc)))
    monkeypatch.setattr(update_mod, "_appliance_ca_status", lambda: (True, ""))
    monkeypatch.setattr(
        "sidecar.app.licensing.guard.get_license_context",
        AsyncMock(return_value=LicenseContext(status=LicenseStatus.ACTIVE, message="ok")),
    )
    monkeypatch.setattr(update_mod, "_health_ok", AsyncMock(return_value=(True, "ok")))
    monkeypatch.setattr(update_mod, "_ha_peer_ok", AsyncMock(return_value=(True, "n/a")))
    agent = _FakeAgent()
    monkeypatch.setattr(host_agent_client, "_uds_transport", lambda: httpx.MockTransport(agent.handler))
    monkeypatch.setattr(config_mod, "SWG_HOST_AGENT_TOKEN_FILE", "")
    monkeypatch.setattr(config_mod, "SWG_HOST_AGENT_TOKEN", "agent-token")
    update_mod.set_state_path_for_test(tmp_path / "state.json")
    yield audit, agent
    update_mod.set_state_path_for_test(None)


def _session(client: TestClient) -> str:
    st, sid = login(client, "root", totp_code=totp_at(SECRET))
    assert st == 200 and sid
    return sid


def _calls(client: TestClient, headers: dict[str, str]) -> dict[str, httpx.Response]:
    body = _tar(_good())
    return {
        "/api/update/upload": client.post(
            "/api/update/upload",
            content=body,
            headers={**headers, "Content-Type": "application/x-tar"},
        ),
        "/api/update/verify": client.post("/api/update/verify", json={"upload_id": UPLOAD_ID}, headers=headers),
        "/api/update/start": client.post(
            "/api/update/start", json={"upload_id": UPLOAD_ID, "action": "apply"}, headers=headers
        ),
        "/api/update/rollback": client.post("/api/update/rollback", json={"confirm": True}, headers=headers),
    }


def test_mutating_update_routes_are_interactive_only() -> None:
    for path in MUTATING:
        assert path_requires_interactive_session(path), path
    # Status stays readable with a token (prefix match must not swallow it).
    assert not path_requires_interactive_session("/api/update/status")


def test_superadmin_api_token_refused_on_every_mutating_update_route(env) -> None:
    audit, agent = env
    with TestClient(app_main.app) as client:
        sid = _session(client)
        created = client.post(
            "/admin/api-tokens",
            json={"name": "auto", "role": "superadmin", "expires_in_days": 30},
            headers=cookie_header(sid),
        )
        assert created.status_code == 200, created.text
        token = created.json()["token"]
        client.cookies.clear()
        hdr = {"Authorization": f"Bearer {token}"}

        for path, r in _calls(client, hdr).items():
            assert r.status_code == 403, (path, r.status_code, r.text)
            assert "interactive" in r.json()["detail"]
        assert agent.calls == []
        assert not [row for row in audit.rows if str(row.get("action", "")).startswith("update.")]

        # Reading the status with the token is still allowed.
        r = client.get("/api/update/status", headers=hdr)
        assert r.status_code == 200, r.text


def test_interactive_superadmin_session_is_accepted(env) -> None:
    audit, agent = env
    with TestClient(app_main.app) as client:
        sid = _session(client)
        got = _calls(client, cookie_header(sid))
        assert got["/api/update/upload"].status_code == 201, got["/api/update/upload"].text
        for path in ("/api/update/verify", "/api/update/start", "/api/update/rollback"):
            assert got[path].status_code == 200, (path, got[path].text)
        assert [c[1] for c in agent.calls] == [
            "/v1/update/upload",
            "/v1/update/verify",
            "/v1/update/apply",
            "/v1/update/rollback",
        ]
        actions = {row.get("action") for row in audit.rows}
        assert {"update.upload", "update.verify", "update.start", "update.rollback"} <= actions
