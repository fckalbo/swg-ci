"""W9-4: break-glass. The local console admin keeps working when the customer's provider is down,
and the sign-in page says which part is down.

Failing first on 6c46734a (no broker routes, no public broker state). Design:
docs/design/w9-4-idp-broker.md §5, threat model T10 and T22. Round 2: the provider is stored in Mongo,
applied and tested through the host agent (keycloak-init), fakes from test_w9_4_broker_routes.
"""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import main as app_main
from sidecar.tests.fake_admin_users import account, as_user, cookie_header, login, session_env
from sidecar.tests.test_w9_4_broker_routes import (
    BODY,
    BROKER,
    CLIENT_ID,
    PUBLIC_STATE,
    SECRET,
    UP,
    UP_HOST,
    FakeHostAgent,
    FakeNet,
    configure_broker_env,
)


def test_provider_down_local_admin_signs_in_and_page_says_which(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    session_env(monkeypatch, tmp_path, [account("breakglass", ["superadmin"])])
    configure_broker_env(monkeypatch, tmp_path)
    # Any SSO re-check would fail too: the local session must not depend on it.
    monkeypatch.setattr(
        auth_mod,
        "refresh_oidc_tokens",
        lambda *_a, **_k: (_ for _ in ()).throw(OSError("identity provider down")),
    )
    with TestClient(app_main.app, raise_server_exceptions=False) as client:
        monkeypatch.setattr(httpx, "AsyncClient", FakeNet)

        st, sid = login(client, "breakglass")
        assert st == 200 and sid
        # The break-glass superadmin connects the company provider, tests it and turns it on.
        assert as_user(client, sid, "PUT", BROKER, json=BODY).status_code == 200
        t = as_user(client, sid, "POST", f"{BROKER}/test")
        assert t.status_code == 200 and t.json()["ok"] is True, t.text[:300]
        assert as_user(client, sid, "POST", f"{BROKER}/enable").status_code == 200

        # The company provider goes down; the next Test (run by keycloak-init) records it.
        FakeHostAgent.test_mode = "provider_down"
        t2 = as_user(client, sid, "POST", f"{BROKER}/test")
        assert t2.status_code == 200 and t2.json()["ok"] is False, t2.text[:300]

        # Local sign-in still works, with its full role.
        st2, sid2 = login(client, "breakglass")
        assert st2 == 200 and sid2
        check = client.get("/admin/auth-check", headers=cookie_header(sid2))
        assert check.status_code == 200, check.text[:300]
        assert "superadmin" in (check.json().get("roles") or [])

        # The public sign-in state names the part that is down, and leaks nothing.
        client.cookies.clear()
        pub = client.get(PUBLIC_STATE)
        assert pub.status_code == 200, pub.text[:300]
        body = pub.json()
        assert body["enabled"] is True
        assert body["reachable"] is False
        assert body["local_sign_in"] is True
        assert body["display_name"] == "Corp sign-in"
        assert body.get("checked_at")
        # Review B P2: the public state is the last Test, not a live probe, and says so.
        assert body["reachable_source"] == "last_test"
        for leak in (SECRET, CLIENT_ID, UP, UP_HOST, "client_secret"):
            assert leak not in pub.text, leak
        # The sidecar itself never reached for the provider.
        assert FakeNet.calls == []


def test_directory_sign_in_paused_by_the_egress_gate_local_admin_still_works(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Ruling R2d (finding W9-4-DIRECTORY-SIGNIN-ON-EGRESS-GATE): with the management egress not ready
    (or an Isolated box whose directory sits on the data LAN), company sign-in stops. The Directory
    row is red with the reason, and the break-glass local admin keeps working."""
    import asyncio

    from sidecar.app import metrics_api
    from sidecar.app.directory_sync import reachability as dr
    from sidecar.tests.test_w9_4_directory_probe_path import FakeAgent, FakeKC, install_directory_fakes

    session_env(monkeypatch, tmp_path, [account("breakglass", ["superadmin"])])
    sidecar_connects = install_directory_fakes(monkeypatch)
    FakeKC.answering = set()
    FakeAgent.egress = {"ready": False, "reason": "the management network is not open yet"}
    monkeypatch.setattr(
        auth_mod,
        "refresh_oidc_tokens",
        lambda *_a, **_k: (_ for _ in ()).throw(OSError("identity service cannot reach the directory")),
    )
    state = asyncio.run(dr.check_once())
    assert state["state"] == "unreachable" and "management egress is not ready" in state["detail"], state
    assert sidecar_connects == []

    with TestClient(app_main.app, raise_server_exceptions=False) as client:
        st, sid = login(client, "breakglass")
        assert st == 200 and sid
        check = client.get("/admin/auth-check", headers=cookie_header(sid))
        assert check.status_code == 200, check.text[:300]
        assert "superadmin" in (check.json().get("roles") or [])
    row = asyncio.run(metrics_api._directory_reachability_row())
    assert row["status"] == "unhealthy" and "management egress is not ready" in row["detail"], row
