"""W7 AS-1: the heartbeat's activity fields, and the directory user SID the group match needs.

Contract ``heartbeat`` section (``pilot-connector/internal/activity/testdata/contract_v1.json``):
``activity_state`` is always sent, ``session_users`` only while the desired state is on, ``activity_sensor``
carries counters. The box stores ``session_users`` only while its switch (and the install flag) is on, and
drops service accounts and session 0 itself, whatever the PC sent. Every other heartbeat field keeps
today's behaviour, and a malformed activity field never costs the rest of the heartbeat.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from starlette.requests import Request

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.directory_sync import ldap_browse
from sidecar.app.pilot import routes as pilot_routes
from sidecar.tests.test_endpoint_activity_switches import CHANGED_AT, DocColl, _switch_doc

REPO = Path(__file__).resolve().parents[2]
HB = json.loads((REPO / "pilot-connector/internal/activity/testdata/contract_v1.json").read_text())["heartbeat"]

SID_ONE = "S-1-5-21-1000000001-1000000002-1000000003-1105"
DEVICE = {"device_id": "dev-1", "tenant_id": "global"}


def _req(body: Any) -> Request:
    raw = json.dumps(body).encode("utf-8")

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": raw, "more_body": False}

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/pilot/heartbeat",
        "headers": [(b"content-type", b"application/json")],
        "client": ("10.20.0.5", 50123),
    }
    return Request(scope, receive)


@pytest.fixture
def pc(monkeypatch: pytest.MonkeyPatch):
    endpoints = DocColl([{**DEVICE, "status": "active", "hostname": "PC-01", "telemetry": {"os": "linux"}}])
    switches = DocColl([_switch_doc()])
    colls = {"pilot_endpoints": endpoints, "endpoint_switches": switches}
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda name: colls.get(name))
    monkeypatch.setattr(database_mod, "redis_client", None)
    monkeypatch.setattr(config_mod, "AMASTAN_ACTIVITY_SENSOR_ALLOWED", True, raising=False)
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", False)
    monkeypatch.setattr(pilot_routes, "enforce_pilot_license", AsyncMock())
    return SimpleNamespace(endpoints=endpoints, switches=switches)


def _doc(pc) -> dict[str, Any]:
    return pc.endpoints.docs[0]


async def _beat(body: Any) -> dict[str, Any]:
    return await pilot_routes.pilot_heartbeat(_req(body), device=dict(DEVICE))


COLLECTING = HB["examples"]["collecting"]

NOISY_USERS = [
    {"sid": SID_ONE, "account": "EXAMPLE\\user.one", "session_id": 2},
    {"sid": "S-1-5-18", "account": "NT AUTHORITY\\SYSTEM", "session_id": 1},
    {"sid": "S-1-5-19", "account": "NT AUTHORITY\\LOCAL SERVICE", "session_id": 1},
    {"sid": "S-1-5-20", "account": "NT AUTHORITY\\NETWORK SERVICE", "session_id": 1},
    {"sid": "S-1-5-80-1-2-3-4-5", "account": "NT SERVICE\\Example", "session_id": 1},
    {"sid": "S-1-5-90-0-1", "account": "Window Manager\\DWM-1", "session_id": 1},
    {"sid": "S-1-5-96-0-1", "account": "Font Driver Host\\UMFD-1", "session_id": 1},
    {"sid": "S-1-5-21-1000000001-1000000002-1000000003-1106", "account": "EXAMPLE\\user.two", "session_id": 0},
    {"sid": "not-a-sid", "account": "EXAMPLE\\odd", "session_id": 4},
    {"sid": "S-1-5-21-1000000001-1000000002-1000000003-1107", "account": "EXAMPLE\\user.three"},
    "garbage",
]


@pytest.mark.asyncio
async def test_contract_example_is_stored_while_the_box_switch_is_on(pc) -> None:
    assert (await _beat(COLLECTING))["status"] == "ok"
    doc = _doc(pc)
    assert doc["activity_state"] == "collecting"
    assert doc["activity_session_users"] == COLLECTING["session_users"]
    assert list(doc["activity_session_users"][0]) == HB["session_user_fields"]
    assert doc["activity_sensor"] == COLLECTING["activity_sensor"]
    assert list(doc["activity_sensor"]) == HB["sensor_fields"]


@pytest.mark.asyncio
async def test_service_sids_and_session_0_are_dropped_on_the_server(pc) -> None:
    await _beat({"activity_state": "armed", "session_users": NOISY_USERS})
    assert _doc(pc)["activity_session_users"] == [
        {"sid": SID_ONE, "account": "EXAMPLE\\user.one", "session_id": 2}
    ]


@pytest.mark.asyncio
async def test_session_users_not_stored_while_the_box_switch_is_off(pc) -> None:
    await _beat(COLLECTING)
    assert _doc(pc)["activity_session_users"]
    pc.switches.docs = [_switch_doc(box_on=False)]
    await _beat(COLLECTING)
    doc = _doc(pc)
    assert "activity_session_users" not in doc  # and what was stored before is removed
    assert doc["activity_state"] == "collecting"  # state and counters are not personal: kept


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["install_flag_off", "no_document", "unknown_v", "store_error"])
async def test_session_users_not_stored_when_the_switch_cannot_be_read_as_on(pc, monkeypatch, case) -> None:
    if case == "install_flag_off":
        monkeypatch.setattr(config_mod, "AMASTAN_ACTIVITY_SENSOR_ALLOWED", False, raising=False)
    elif case == "no_document":
        pc.switches.docs = []
    elif case == "unknown_v":
        pc.switches.docs = [_switch_doc(v=2)]
    else:
        pc.switches.fail = True
    await _beat(COLLECTING)
    assert "activity_session_users" not in _doc(pc)


@pytest.mark.asyncio
async def test_a_heartbeat_without_session_users_clears_the_stored_list(pc) -> None:
    await _beat(COLLECTING)
    assert _doc(pc)["activity_session_users"]
    await _beat(HB["examples"]["off"])
    doc = _doc(pc)
    assert "activity_session_users" not in doc and doc["activity_state"] == "off"


@pytest.mark.asyncio
async def test_unknown_activity_state_and_sensor_fields_are_ignored(pc) -> None:
    await _beat({"activity_state": "keylogging", "activity_sensor": {"etw_lost": 3, "screens": 9, "dropped_full": "x"}})
    doc = _doc(pc)
    assert "activity_state" not in doc
    assert doc["activity_sensor"] == {"etw_lost": 3}


@pytest.mark.asyncio
async def test_a_malformed_activity_field_keeps_the_rest_of_the_heartbeat(pc) -> None:
    await _beat({"os": "linux-test", "proxy_ok": True, "session_users": "not-a-list", "activity_sensor": [1]})
    doc = _doc(pc)
    assert doc["telemetry"]["os"] == "linux-test" and doc["telemetry"]["proxy_ok"] is True
    assert doc.get("activity_session_users") is None


@pytest.mark.asyncio
async def test_a_heartbeat_with_no_activity_fields_is_today_s_heartbeat(pc) -> None:
    await _beat({"os": "linux-test", "future_field": {"x": 1}, "os_user": "EXAMPLE\\user.one"})
    doc = _doc(pc)
    assert doc["telemetry"]["os"] == "linux-test" and doc["os_user"] == "EXAMPLE\\user.one"
    assert "future_field" not in doc and "future_field" not in doc["telemetry"]
    assert not any(k.startswith("activity_") for k in doc)


@pytest.mark.asyncio
async def test_session_users_are_capped_and_trimmed(pc) -> None:
    many = [
        {"sid": f"S-1-5-21-1-2-3-{2000 + i}", "account": "EXAMPLE\\" + ("x" * 600), "session_id": i + 1}
        for i in range(200)
    ]
    await _beat({"activity_state": "armed", "session_users": many})
    stored = _doc(pc)["activity_session_users"]
    assert 0 < len(stored) <= 64
    assert all(len(u["account"]) <= 256 for u in stored)


# ---------------------------------------------------------------- directory users carry their SID


def test_user_attributes_ask_for_object_sid() -> None:
    assert "objectSid" in ldap_browse._USER_ATTRS


def test_inventory_users_carry_the_object_sid(monkeypatch) -> None:
    class _Conn:
        entries: list[dict[str, Any]] = []
        # W11 round 2 (F1): a page counts only with an LDAP result; answer success like ldap3 (no paging
        # control: one page).
        result: dict[str, Any] = {"result": 0, "description": "success"}

        def search(self, **kwargs: Any) -> bool:
            if "computer)" in kwargs["search_filter"] and "!(" not in kwargs["search_filter"]:
                self.entries = []
            else:
                assert "objectSid" in kwargs["attributes"]
                self.entries = [
                    {"objectGUID": "0f0e0d0c-0b0a-0908-0706-050403020100", "sAMAccountName": "user.one",
                     "distinguishedName": "CN=user.one,OU=Staff,DC=example,DC=test", "objectSid": SID_ONE},
                    {"objectGUID": "1f0e0d0c-0b0a-0908-0706-050403020100", "sAMAccountName": "user.nosid",
                     "distinguishedName": "CN=user.nosid,OU=Staff,DC=example,DC=test"},
                ]
            return True

        def unbind(self) -> None:
            return None

    monkeypatch.setitem(sys.modules, "ldap3", SimpleNamespace(SUBTREE="SUBTREE", BASE="BASE"))
    monkeypatch.setattr(ldap_browse, "_bind_connection", lambda *_a, **_k: _Conn())
    users, _computers = ldap_browse.list_inventory_sync(
        connection_url="ldaps://dc.example.test", bind_dn="CN=bind", bind_password="x", use_start_tls=False,
        selected_ou_dns=["OU=Staff,DC=example,DC=test"], include_users=True, include_computers=False,
        last_seen=CHANGED_AT,
    )
    by_name = {u.name: u for u in users}
    assert by_name["user.one"].sid == SID_ONE
    assert by_name["user.nosid"].sid == ""
    assert by_name["user.one"].to_dict()["sid"] == SID_ONE


def test_inventory_record_sid_round_trips_and_old_snapshots_read_empty() -> None:
    from sidecar.app.directory_sync.models import InventoryRecord

    rec = InventoryRecord.from_dict({"object_guid": "g", "kind": "user", "name": "n", "ou_dn": "o", "last_seen": "t",
                                     "sid": SID_ONE})
    assert rec.sid == SID_ONE and InventoryRecord.from_dict(rec.to_dict()) == rec
    old = InventoryRecord.from_dict({"object_guid": "g", "kind": "user", "name": "n", "ou_dn": "o", "last_seen": "t"})
    assert old.sid == ""
    # Positional construction (callers elsewhere) is unchanged.
    assert InventoryRecord("g", "user", "n", "o", "t").disabled is False


# ---------------------------------------------------------------- contract v1 amendment (CTO ruling on AS-4)


@pytest.mark.asyncio
@pytest.mark.parametrize("state", HB["activity_state"])
async def test_every_contract_activity_state_is_stored(pc, state) -> None:
    assert "expired" in HB["activity_state"]
    await _beat({"activity_state": state})
    assert _doc(pc)["activity_state"] == state


@pytest.mark.asyncio
async def test_session_user_state_is_kept_when_known_and_dropped_when_not(pc) -> None:
    assert HB["session_user_states"] == ["not_listed", "notice_pending", "collecting", "tray_closed"]
    users = [
        {"sid": f"S-1-5-21-1-2-3-{3000 + i}", "account": f"EXAMPLE\\u{i}", "session_id": i + 1, "state": st}
        for i, st in enumerate(HB["session_user_states"])
    ]
    users += [
        {"sid": "S-1-5-21-1-2-3-3100", "account": "EXAMPLE\\odd", "session_id": 9, "state": "keylogging"},
        {"sid": "S-1-5-21-1-2-3-3101", "account": "EXAMPLE\\old", "session_id": 10},
        {"sid": "S-1-5-21-1-2-3-3102", "account": "EXAMPLE\\new", "session_id": 11, "future": 1},
    ]
    await _beat({"activity_state": "armed", "session_users": users})
    stored = {u["account"]: u for u in _doc(pc)["activity_session_users"]}
    for i, st in enumerate(HB["session_user_states"]):
        assert stored[f"EXAMPLE\\u{i}"]["state"] == st
        assert list(stored[f"EXAMPLE\\u{i}"]) == HB["session_user_fields"]
    # An unknown state is dropped, the user kept (still a reported session); no state is fine;
    # an unknown key is ignored, never stored.
    assert "state" not in stored["EXAMPLE\\odd"] and "state" not in stored["EXAMPLE\\old"]
    assert set(stored["EXAMPLE\\new"]) == {"sid", "account", "session_id"}


@pytest.mark.asyncio
async def test_every_contract_sensor_counter_is_stored(pc) -> None:
    counters = {name: i + 1 for i, name in enumerate(HB["sensor_fields"])}
    assert "source_restarts" in counters
    await _beat({"activity_state": "collecting", "activity_sensor": {**counters, "unknown_counter": 5}})
    assert _doc(pc)["activity_sensor"] == counters
