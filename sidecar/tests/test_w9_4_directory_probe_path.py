"""W9-4 (ruling W9-4 LDAP SOURCE): the Directory health row probes LDAP from Keycloak's path.

Failing first on 1b04b56e. Design: docs/design/w9-4-idp-broker.md §7.1, threat model T16.

Once Keycloak's default route is the management egress bridge (W9-1e + W9-4), its LDAP traffic leaves
from SWG_MGMT_IP. The sidecar is never on that bridge (W9-1 Q10), so a TCP connect from the sidecar
(today's LABA-11 check, ``directory_sync/reachability.probe_targets``) would test a different path and
could stay green while company sign-in fails. The check therefore asks **Keycloak itself** to connect:
``POST /admin/realms/<realm>/testLDAPConnection`` with ``action=testConnection``, one call per
directory address, through the directory client the sidecar already has (``manage-realm``, part of the
pinned six roles; no new role). No bind: neither ``componentId`` nor ``bindCredential`` is sent, so the
stored bind password is never used, read or logged.

On failure the row is red with a plain reason naming the management address, for example
"directory not reachable from the management address 198.51.100.20: allow it in the firewall".
Keycloak not answering is ``unknown``: the sidecar never falls back to probing on its own.

Ruling R2d (finding W9-4-DIRECTORY-SIGNIN-ON-EGRESS-GATE): when the management egress is not ready
(W9-1e's gate is closed), directory sign-in stops. The row says so by name, from the egress state the
host agent reads (``GET /v1/net/mgmt-egress``, W9-1e's ``/run/amastan/egress/mgmt-egress.json``), instead of
the firewall hint.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest

from sidecar.app import admin_keycloak_ldap as kl
from sidecar.app import host_agent_client
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.directory_sync import reachability as dr
from sidecar.tests.conftest import FakeRedis

KC = "http://keycloak:8080"
REALM = "ai-swg"
MGMT_IP = "198.51.100.20"
BIND_SECRET = "bind-secret-never-read-w94"
TEST_URL = f"{KC}/admin/realms/{REALM}/testLDAPConnection"
EGRESS_PATH = "/v1/net/mgmt-egress"
CONNECTION_URL = "ldaps://dc01.corp.example:636 ldap://dc02.corp.example:389"


class FakeKC:
    """``httpx.AsyncClient`` stand-in for Keycloak's LDAP test endpoint."""

    calls: list[tuple[str, str, Any]] = []
    answering: set[str] = set()

    def __init__(self, *_a, **_k) -> None:
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_a):
        return None

    async def aclose(self) -> None:
        return None

    async def post(self, url, json=None, **k):  # noqa: A002 - mirrors httpx
        FakeKC.calls.append(("POST", str(url), json if json is not None else k.get("data")))
        req = httpx.Request("POST", str(url))
        if str(url) != TEST_URL:
            raise httpx.ConnectError(f"unexpected URL in test: {url}", request=req)
        target = str((json or {}).get("connectionUrl") or "")
        if target in FakeKC.answering:
            return httpx.Response(204, request=req)
        return httpx.Response(400, json={"errorMessage": "LDAP test error"}, request=req)

    async def request(self, method, url, **k):
        if str(method).upper() == "POST":
            return await self.post(url, **k)
        raise httpx.ConnectError(f"unexpected call in test: {method} {url}", request=httpx.Request(method, str(url)))


class FakeAgent:
    egress: dict = {"ready": True, "reason": ""}
    calls: list[tuple[str, str]] = []
    mode = "ok"  # ok | down | timeout | error_status

    @classmethod
    async def request(cls, method, path, json=None, *, timeout=None):  # noqa: A002 - mirrors the client
        cls.calls.append((str(method).upper(), str(path)))
        req = httpx.Request(method, "http://agent" + str(path))
        if cls.mode == "down":
            raise httpx.ConnectError("[Errno 2] No such file or directory: '/run/amastan-agent/agent.sock'", request=req)
        if cls.mode == "timeout":
            raise httpx.ReadTimeout("timed out", request=req)
        if cls.mode == "error_status":
            raise httpx.HTTPStatusError("500", request=req, response=httpx.Response(500, request=req))
        if str(path) == EGRESS_PATH:
            return dict(cls.egress)
        raise httpx.HTTPStatusError(
            "404", request=httpx.Request(method, "http://agent" + path), response=httpx.Response(404)
        )


def install_directory_fakes(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, int]]:
    """Keycloak (LDAP component + test endpoint), host agent (egress state) and a sidecar-socket trap.
    Returns the list of connects the sidecar tried itself (must stay empty)."""
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_URL", KC)
    monkeypatch.setattr(config_mod, "KEYCLOAK_REALM", REALM)
    monkeypatch.setattr(config_mod, "SWG_MGMT_IP", MGMT_IP)
    monkeypatch.setattr(kl, "_kc_configured", lambda: True)

    async def token(_client):
        return "tok"

    async def comps(_client, _token):
        return [
            {
                "id": "c1",
                "providerId": "ldap",
                "name": config_mod.KEYCLOAK_LDAP_COMPONENT_NAME,
                "config": {"connectionUrl": [CONNECTION_URL], "bindCredential": [BIND_SECRET]},
            }
        ]

    async def never(*_a, **_k):
        raise AssertionError("the directory check must never read the bind password")

    monkeypatch.setattr(kl, "_master_token", token)
    monkeypatch.setattr(kl, "_list_user_storage_components", comps)
    monkeypatch.setattr(kl, "_resolve_ldap_bind_password", never)
    monkeypatch.setattr(httpx, "AsyncClient", FakeKC)
    FakeKC.calls, FakeKC.answering = [], set()
    FakeAgent.egress, FakeAgent.calls, FakeAgent.mode = {"ready": True, "reason": ""}, [], "ok"
    monkeypatch.setattr(host_agent_client, "host_agent_request", FakeAgent.request)

    sidecar_connects: list[tuple[str, int]] = []

    async def trap(host, port, *a, **k):
        sidecar_connects.append((str(host), int(port)))
        raise OSError("the sidecar must not probe the directory itself")

    monkeypatch.setattr(asyncio, "open_connection", trap)

    class Svc:
        async def publish(self, event_id: str, **fields):
            return None

    monkeypatch.setattr(dr, "get_notification_service", lambda: Svc())
    return sidecar_connects


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch):
    redis = FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    return redis, install_directory_fakes(monkeypatch)


def _test_bodies() -> list[dict]:
    return [b for m, u, b in FakeKC.calls if m == "POST" and u == TEST_URL]


@pytest.mark.asyncio
async def test_probe_runs_in_keycloak_not_from_the_sidecar(env) -> None:
    redis, sidecar_connects = env
    FakeKC.answering = {"ldaps://dc01.corp.example:636", "ldap://dc02.corp.example:389"}
    state = await dr.check_once()
    assert state["state"] == "reachable", state
    assert sidecar_connects == [], "the sidecar is not on Keycloak's path; it must not probe"
    bodies = _test_bodies()
    assert {b.get("connectionUrl") for b in bodies} <= FakeKC.answering and bodies
    for b in bodies:
        assert b.get("action") == "testConnection"
        assert "componentId" not in b and "bindCredential" not in b
    assert BIND_SECRET not in json.dumps(FakeKC.calls) and BIND_SECRET not in json.dumps(redis.kv)


@pytest.mark.asyncio
async def test_any_one_controller_answering_from_keycloak_is_enough(env) -> None:
    _redis, sidecar_connects = env
    FakeKC.answering = {"ldap://dc02.corp.example:389"}
    state = await dr.check_once()
    assert state["state"] == "reachable", state
    assert sidecar_connects == []


@pytest.mark.asyncio
async def test_unreachable_is_red_and_names_the_management_address(env) -> None:
    from sidecar.app import metrics_api

    _redis, sidecar_connects = env
    FakeKC.answering = set()
    state = await dr.check_once()
    assert state["state"] == "unreachable", state
    assert sidecar_connects == []
    detail = state["detail"]
    assert f"not reachable from the management address {MGMT_IP}" in detail, detail
    assert "firewall" in detail and "dc01.corp.example:636" in detail and "dc02.corp.example:389" in detail
    assert "LDAP test error" not in detail
    row = await metrics_api._directory_reachability_row()
    assert row["status"] == "unhealthy" and row["detail"] == detail, row


@pytest.mark.asyncio
async def test_keycloak_down_is_unknown_never_a_sidecar_probe(env, monkeypatch: pytest.MonkeyPatch) -> None:
    redis, sidecar_connects = env
    # Targets kept from an earlier check (host and port only), as LABA-11 keeps them today.
    redis.kv[dr.TARGETS_KEY] = json.dumps({"targets": [["dc01.corp.example", 636]], "saved_at": 1.0})

    async def down(_client):
        raise kl.KeycloakUnreachable()

    monkeypatch.setattr(kl, "_master_token", down)
    state = await dr.check_once()
    assert sidecar_connects == [], "with Keycloak down the sidecar still must not probe on its own"
    assert state["state"] == "unknown", state
    assert "identity service" in state["detail"]


@pytest.mark.asyncio
async def test_closed_management_egress_is_named_not_blamed_on_the_firewall(env) -> None:
    """Finding W9-4-DIRECTORY-SIGNIN-ON-EGRESS-GATE: the loss is visible, with the real reason."""
    from sidecar.app import metrics_api

    _redis, sidecar_connects = env
    FakeKC.answering = set()
    FakeAgent.egress = {"ready": False, "reason": "the management network is not open yet"}
    state = await dr.check_once()
    assert state["state"] == "unreachable", state
    assert sidecar_connects == []
    assert state["detail"].startswith(
        "directory sign-in is paused: the management egress is not ready (the management network is not open yet)"
    ), state["detail"]
    assert ("GET", EGRESS_PATH) in FakeAgent.calls
    row = await metrics_api._directory_reachability_row()
    assert row["status"] == "unhealthy" and row["detail"] == state["detail"], row


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["down", "timeout", "error_status"])
async def test_host_agent_failure_falls_back_to_the_firewall_sentence(env, mode) -> None:
    """Ruling R2e (re-review 2 A P3): when the egress state cannot be read, the row is still red, with
    the firewall sentence: never green, never the egress wording, never the raw error."""
    from sidecar.app import metrics_api

    _redis, sidecar_connects = env
    FakeKC.answering = set()
    FakeAgent.mode = mode
    state = await dr.check_once()
    assert state["state"] == "unreachable", state
    assert sidecar_connects == []
    detail = state["detail"]
    assert detail.startswith(f"directory not reachable from the management address {MGMT_IP}: allow it in the firewall"), detail
    assert "egress" not in detail and "Errno" not in detail and "agent.sock" not in detail
    assert ("GET", EGRESS_PATH) in FakeAgent.calls, "the egress state must have been asked for"
    row = await metrics_api._directory_reachability_row()
    assert row["status"] == "unhealthy" and row["detail"] == detail, row


# Ruling W9-4 Q1 (CTO): the chain from the host firewall's file to the Directory row. The closed
# state is the document amastan-host-firewall.sh writes for a closed management plane
# (egress_resolve, sort_keys). It is put at the writer's path under a test root, read by the lab
# host agent's own reader at its default path under the same root, and that answer is what the
# sidecar gets from GET /v1/net/mgmt-egress. Before the fix the reader looked elsewhere: "unknown",
# so the row gave the firewall sentence instead of "egress not ready".
def _host_firewall_state_path() -> str:
    import re
    from pathlib import Path

    fw = Path(__file__).resolve().parents[2] / "packaging/host/firewall/amastan-host-firewall.sh"
    m = re.search(r"^EGRESS_STATE_FILE=\$\(fw_test_gated_path AMASTAN_MGMT_EGRESS_STATE (\S+)\)$",
                  fw.read_text(encoding="utf-8"), re.M)
    assert m, "amastan-host-firewall.sh no longer names its egress state file: update this test"
    return m.group(1)


def _lab_host_agent_broker_ops(monkeypatch: pytest.MonkeyPatch):
    import importlib.util
    from pathlib import Path

    monkeypatch.delenv("AMASTAN_MGMT_EGRESS_STATE", raising=False)  # its default, not an override
    path = Path(__file__).resolve().parents[2] / "host-agent/swg_host_agent/broker_ops.py"
    spec = importlib.util.spec_from_file_location("w9_4_lab_broker_ops", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.asyncio
async def test_a_closed_host_firewall_state_file_shows_egress_not_ready(env, tmp_path, monkeypatch) -> None:
    from sidecar.app import metrics_api

    _redis, sidecar_connects = env
    root = tmp_path / "root"
    written = root / _host_firewall_state_path().lstrip("/")
    written.parent.mkdir(parents=True)
    written.write_text(json.dumps({"iface": None, "not_ready_since": 1766400000, "reason": "management_plane_closed",
                                   "src": None, "state": "not_ready", "subnet": "172.31.4.0/28"}, sort_keys=True) + "\n",
                       encoding="utf-8")
    ops = _lab_host_agent_broker_ops(monkeypatch)
    FakeAgent.egress = ops.read_mgmt_egress_state(root / str(ops.MGMT_EGRESS_STATE).lstrip("/"))
    FakeKC.answering = set()
    state = await dr.check_once()
    assert state["state"] == "unreachable", state
    assert sidecar_connects == []
    assert state["detail"].startswith(
        "directory sign-in is paused: the management egress is not ready (the management network is closed)"
    ), (FakeAgent.egress, state["detail"])
    row = await metrics_api._directory_reachability_row()
    assert row["status"] == "unhealthy" and row["detail"] == state["detail"], row
