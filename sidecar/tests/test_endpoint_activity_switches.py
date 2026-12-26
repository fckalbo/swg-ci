"""W7 AS-1: endpoint activity switches and the desired-state ``activity`` block (appliance side).

Design ``reports/w7-endpoint-activity-plan.md`` §3.8, §4.1, §4.6, §6.3 (SC-T10..T12). Every appliance
switch must be on, in order: the install flag ``AMASTAN_ACTIVITY_SENSOR_ALLOWED`` (default 0, the console
cannot override it), the box switch, the licence feature ``endpoint_activity`` (in every minted pack; never
granted without a valid licence: no licence, Community Lite and an expired licence read off), and a
directory group switch. Anything else, a missing or unknown switch document, or a read error: the block is
exactly ``{"v": 1, "on": false}``. A PC is told only about its own enabled people (the users it reported
in ``session_users``); it never learns who else is monitored.

The emitted block is checked against the wire contract the agent tests read
(``pilot-connector/internal/activity/testdata/contract_v1.json``), read from the repo, never copied.
"""

from __future__ import annotations

import copy
import importlib
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app import audit_chain
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.auth import Identity
from sidecar.app.directory_sync import store as dstore
from sidecar.app.directory_sync.models import DirectoryGroupRecord, InventoryRecord, InventorySnapshot
from sidecar.app.licensing.schema import LicenseContext, LicensePayload, LicenseStatus
from sidecar.app.pilot import desired_state as ds
from sidecar.tests.fake_directory_groups import FakeGroupsCollection
from sidecar.tests.test_audit_chain_verify_w2 import KEY, MemColl, MemMeta

REPO = Path(__file__).resolve().parents[2]
CONTRACT = json.loads((REPO / "pilot-connector/internal/activity/testdata/contract_v1.json").read_text())
DS = CONTRACT["desired_state"]

TENANT = "global"
GROUP_SID = "S-1-5-21-1000000001-1000000002-1000000003-1201"
OTHER_GROUP_SID = "S-1-5-21-1000000001-1000000002-1000000003-1202"
SID_ONE = "S-1-5-21-1000000001-1000000002-1000000003-1105"
SID_TWO = "S-1-5-21-1000000001-1000000002-1000000003-1106"
SID_THREE = "S-1-5-21-1000000001-1000000002-1000000003-1107"
ACCOUNT_ONE = "EXAMPLE\\user.one"
ACCOUNT_TWO = "EXAMPLE\\user.two"
ACCOUNT_THREE = "EXAMPLE\\user.three"
CHANGED_AT = "2027-01-12T08:00:00.000Z"
OFF = {"v": 1, "on": False}


def _policy():
    return importlib.import_module("sidecar.app.endpoint_activity.policy")


def _switches():
    return importlib.import_module("sidecar.app.endpoint_switches")


# ---------------------------------------------------------------- in-memory Motor-style collection


def _get(doc: dict[str, Any], path: str) -> Any:
    cur: Any = doc
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _set(doc: dict[str, Any], path: str, value: Any) -> None:
    parts = path.split(".")
    cur = doc
    for part in parts[:-1]:
        cur = cur.setdefault(part, {})
    cur[parts[-1]] = value


def _unset(doc: dict[str, Any], path: str) -> None:
    parts = path.split(".")
    cur: Any = doc
    for part in parts[:-1]:
        cur = cur.get(part) if isinstance(cur, dict) else None
        if cur is None:
            return
    if isinstance(cur, dict):
        cur.pop(parts[-1], None)


def _match(doc: dict[str, Any], query: dict[str, Any]) -> bool:
    for key, want in query.items():
        have = _get(doc, key)
        if isinstance(want, dict) and "$ne" in want:
            if have == want["$ne"]:
                return False
        elif have != want:
            return False
    return True


class DocColl:
    """find_one / update_one with $set / $setOnInsert / $unset on dotted paths, upsert; ``fail`` raises."""

    def __init__(self, docs: list[dict[str, Any]] | None = None) -> None:
        self.docs = [copy.deepcopy(d) for d in docs or []]
        self.fail = False
        self.writes = 0

    async def find_one(self, query: dict[str, Any] | None = None, *_a: Any, **_k: Any) -> dict[str, Any] | None:
        if self.fail:
            raise RuntimeError("store down")
        for doc in self.docs:
            if _match(doc, query or {}):
                return copy.deepcopy(doc)
        return None

    async def update_one(self, query: dict[str, Any], update: dict[str, Any], upsert: bool = False, **_k: Any):
        if self.fail:
            raise RuntimeError("store down")
        self.writes += 1
        doc = next((d for d in self.docs if _match(d, query)), None)
        if doc is None:
            if not upsert:
                return SimpleNamespace(modified_count=0, matched_count=0)
            doc = {k: v for k, v in query.items() if not isinstance(v, dict)}
            for path, value in (update.get("$setOnInsert") or {}).items():
                _set(doc, path, copy.deepcopy(value))
            self.docs.append(doc)
        for path, value in (update.get("$set") or {}).items():
            _set(doc, path, copy.deepcopy(value))
        for path in update.get("$unset") or {}:
            _unset(doc, path)
        return SimpleNamespace(modified_count=1, matched_count=1)


# ---------------------------------------------------------------- the box


def _ctx(features: list[str] | None = None, status: LicenseStatus = LicenseStatus.ACTIVE) -> LicenseContext:
    feats = ["category_blocking", "endpoint_activity"] if features is None else features
    payload = LicensePayload(lic_id="lic-test", issued_at=0, expires_at=4102444800, enabled_features=feats)
    return LicenseContext(status=status, payload=payload if status != LicenseStatus.MISSING else None)


def _switch_doc(*, box_on: bool = True, groups: dict[str, Any] | None = None, v: Any = 1, **extra: Any) -> dict:
    activity = {
        "box": {"on": box_on, "changed_at": CHANGED_AT},
        "groups": {GROUP_SID: {"on": True, "name": "Finance"}} if groups is None else groups,
        "notice": {"version": 3, "contact": "IT desk, extension 1234", "lang": "fr"},
        "changed_at": CHANGED_AT,
    }
    doc = {"tenant_id": TENANT, "v": v, "activity": activity}
    doc.update(extra)
    return doc


def _device(device_id: str, users: list[tuple[str, str, int]], hostname: str = "PC-01") -> dict[str, Any]:
    return {
        "device_id": device_id,
        "tenant_id": TENANT,
        "status": "active",
        "hostname": hostname,
        "activity_session_users": [{"sid": s, "account": a, "session_id": n} for s, a, n in users],
    }


async def _seed_directory(*, with_sids: bool = True) -> None:
    """Finance (GROUP_SID) holds user.one and user.three; Sales (OTHER_GROUP_SID) holds user.two."""
    users = [
        InventoryRecord(object_guid="g-one", kind="user", name="user.one", ou_dn="OU=Staff", last_seen="t",
                        sid=SID_ONE if with_sids else ""),
        InventoryRecord(object_guid="g-two", kind="user", name="user.two", ou_dn="OU=Staff", last_seen="t",
                        sid=SID_TWO if with_sids else ""),
        InventoryRecord(object_guid="g-three", kind="user", name="user.three", ou_dn="OU=Staff", last_seen="t",
                        sid=SID_THREE if with_sids else ""),
        # A directory user whose name is the one Windows gives its own service account.
        InventoryRecord(object_guid="g-system", kind="user", name="SYSTEM", ou_dn="OU=Staff", last_seen="t"),
    ]
    await dstore.save_snapshot(TENANT, InventorySnapshot(users=users, synced_at="t", selected_ou_dns=["OU=Staff"]))
    groups = [
        DirectoryGroupRecord(object_guid="grp-fin", sid=GROUP_SID, dn="CN=Finance,OU=Staff", cn="Finance",
                             member_user_guids=["g-one", "g-three", "g-system"], member_count=3),
        DirectoryGroupRecord(object_guid="grp-sales", sid=OTHER_GROUP_SID, dn="CN=Sales,OU=Staff", cn="Sales",
                             member_user_guids=["g-two"], member_count=1),
    ]
    await dstore.replace_groups(TENANT, groups, synced_at="t")


@pytest.fixture
def box(monkeypatch: pytest.MonkeyPatch):
    """Install flag on, licence with the feature, box and Finance switched on, two PCs, a directory."""
    dstore.reset_memory_store()
    switches = DocColl([_switch_doc()])
    endpoints = DocColl(
        [
            _device("dev-1", [(SID_ONE, ACCOUNT_ONE, 2), (SID_TWO, ACCOUNT_TWO, 3)]),
            _device("dev-2", [(SID_THREE, ACCOUNT_THREE, 2)], hostname="PC-02"),
        ]
    )
    # W11 round 5: the group member lists live in Mongo only, so the directory groups need a collection.
    colls = {
        "endpoint_switches": switches,
        "pilot_endpoints": endpoints,
        dstore.GROUPS_COLLECTION: FakeGroupsCollection(),
    }
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda name: colls.get(name))
    monkeypatch.setattr(database_mod, "redis_client", None)
    monkeypatch.setattr(config_mod, "AMASTAN_ACTIVITY_SENSOR_ALLOWED", True, raising=False)
    ctx = {"value": _ctx()}

    async def _resolve() -> LicenseContext:
        return ctx["value"]

    monkeypatch.setattr(ds, "resolve_license_context", _resolve)
    monkeypatch.setattr(ds.policy_mod, "get_policy", AsyncMock(return_value={"version": 1}))
    monkeypatch.setattr("sidecar.app.certificates.load_trust_material", lambda: {"ca_fingerprint": "", "ca_cert_pem": ""})
    monkeypatch.setattr(ds.config, "PILOT_DEFAULT_GATEWAY_HOST", "")
    yield SimpleNamespace(switches=switches, endpoints=endpoints, ctx=ctx, colls=colls)
    dstore.reset_memory_store()


async def _block(device_id: str = "dev-1") -> dict[str, Any]:
    await _seed_directory()
    body = await ds.build_desired_state(TENANT, device_id)
    return body["activity"]


# ---------------------------------------------------------------- the block matches the contract


@pytest.mark.asyncio
async def test_on_block_matches_the_wire_contract(box) -> None:
    block = await _block()
    assert DS["key"] == "activity"
    assert list(block) == DS["fields"]
    assert block["v"] == 1 and block["on"] is True
    for user in block["users"]:
        assert list(user) == DS["user_fields"]
    assert set(block["kinds"]) <= set(DS["kinds"]) and block["kinds"]
    rd = DS["retention_days"]
    assert rd["min"] <= block["retention_days"] <= rd["max"]
    assert block["retention_days"] == rd["default"]  # AS-2 owns the setting; constant default until then
    assert list(block["notice"]) == DS["notice_fields"]
    assert block["notice"]["lang"] in DS["langs"]
    assert block["notice"] == {"version": 3, "contact": "IT desk, extension 1234", "lang": "fr"}
    assert block["changed_at"] == CHANGED_AT


@pytest.mark.asyncio
async def test_off_form_is_exactly_the_contract_off_example(box) -> None:
    box.switches.docs = [_switch_doc(box_on=False)]
    block = await _block()
    assert block == OFF == DS["examples"]["off_flag"]


# ---------------------------------------------------------------- SC-T10, SC-T11


@pytest.mark.asyncio
async def test_sc_t10_install_flag_off_is_off_whatever_the_other_switches_say(box, monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "AMASTAN_ACTIVITY_SENSOR_ALLOWED", False, raising=False)
    assert await _block() == OFF


def test_sc_t10_install_flag_defaults_to_0(monkeypatch) -> None:
    monkeypatch.delenv("AMASTAN_ACTIVITY_SENSOR_ALLOWED", raising=False)
    # A fresh copy under the package name (config.py imports siblings relatively); the live module is
    # not reloaded, so no other test's patch moves.
    spec = importlib.util.spec_from_file_location("sidecar.app._cfg_probe", REPO / "sidecar/app/config.py")
    probe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(probe)
    assert probe.AMASTAN_ACTIVITY_SENSOR_ALLOWED is False


@pytest.mark.asyncio
async def test_sc_t11_licence_without_the_feature_is_off(box) -> None:
    box.ctx["value"] = _ctx(["category_blocking", "dlp_scanning"])
    assert await _block() == OFF


@pytest.mark.asyncio
async def test_sc_t11_unreadable_licence_context_is_off(box) -> None:
    class _Odd:  # what an older caller or a broken store might hand over
        def has_feature(self, _f) -> bool:
            return True

    box.ctx["value"] = _Odd()
    assert await _block() == OFF


def test_sc_t11_every_minted_pack_includes_endpoint_activity_the_no_licence_set_does_not() -> None:
    # FINDING W7-NO-LICENCE-IMPLICIT-GRANT (CTO ruling): COMMUNITY_LITE_FEATURES is also what no licence
    # and an expired licence fall back to, so it never carries endpoint_activity.
    from sidecar.app.licensing import bootstrap, entitlements
    from sidecar.app.licensing.schema import FEATURE_CATALOGUE, Feature

    assert Feature("endpoint_activity").value == "endpoint_activity"
    assert "endpoint_activity" not in entitlements.COMMUNITY_LITE_FEATURES
    assert "endpoint_activity" in entitlements.COMMUNITY_STANDARD_FEATURES
    assert "endpoint_activity" in bootstrap._DEV_FEATURES
    assert "endpoint_activity" in {row["id"] for row in FEATURE_CATALOGUE}
    tool_path = REPO / "tools/vendor-licensing/amastan_license.py"
    spec = importlib.util.spec_from_file_location("amastan_license_probe", tool_path)
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    missing = [slug for slug, (_n, _p, feats) in tool.PACKS.items() if "endpoint_activity" not in feats]
    assert missing == []


@pytest.mark.asyncio
async def test_sc_t11_community_lite_without_a_licence_file_is_off(box) -> None:
    box.ctx["value"] = _ctx(status=LicenseStatus.MISSING)
    assert await _block() == OFF
    assert _policy().licensed(_ctx(status=LicenseStatus.MISSING)) is False


@pytest.mark.asyncio
async def test_sc_t11_a_licence_listing_endpoint_activity_is_on(box) -> None:
    box.ctx["value"] = _ctx(["category_blocking", "endpoint_activity"])
    block = await _block()
    assert block["on"] is True
    assert _policy().licensed(_ctx(["endpoint_activity"])) is True


@pytest.mark.asyncio
async def test_sc_t11_an_expired_licence_listing_endpoint_activity_is_off(box) -> None:
    # The expired payload still lists the feature; an expired licence falls back to the no-licence set.
    expired = _ctx(["category_blocking", "endpoint_activity"], status=LicenseStatus.EXPIRED)
    assert expired.payload is not None and "endpoint_activity" in expired.payload.enabled_features
    box.ctx["value"] = expired
    assert await _block() == OFF
    assert _policy().licensed(expired) is False


@pytest.mark.asyncio
@pytest.mark.parametrize("state", [LicenseStatus.INVALID, LicenseStatus.UNVERIFIED])
async def test_sc_t11_an_invalid_or_unverified_licence_listing_endpoint_activity_is_off(box, state) -> None:
    # The same payload, listing the feature: on while valid; off once invalid or unverified (no-licence set).
    feats = ["category_blocking", "endpoint_activity"]
    box.ctx["value"] = _ctx(feats)
    assert (await _block())["on"] is True
    bad = _ctx(feats, status=state)
    assert bad.payload is not None and "endpoint_activity" in bad.payload.enabled_features
    box.ctx["value"] = bad
    assert await _block() == OFF
    assert _policy().licensed(bad) is False


# ---------------------------------------------------------------- each switch off alone


@pytest.mark.asyncio
@pytest.mark.parametrize("switch", ["install", "box", "licence", "group", "all_groups_missing"])
async def test_each_switch_off_alone_keeps_the_block_off(box, monkeypatch, switch: str) -> None:
    if switch == "install":
        monkeypatch.setattr(config_mod, "AMASTAN_ACTIVITY_SENSOR_ALLOWED", False, raising=False)
    elif switch == "box":
        box.switches.docs = [_switch_doc(box_on=False)]
    elif switch == "licence":
        box.ctx["value"] = _ctx(["category_blocking"])
    elif switch == "group":
        box.switches.docs = [_switch_doc(groups={GROUP_SID: {"on": False, "name": "Finance"}})]
    else:
        box.switches.docs = [_switch_doc(groups={})]
    assert await _block() == OFF


# ---------------------------------------------------------------- SC-T12: only this PC's enabled people


@pytest.mark.asyncio
async def test_sc_t12_lists_only_this_pcs_enabled_users(box) -> None:
    block = await _block("dev-1")
    # user.two is on dev-1 but in Sales (off); user.three is enabled but on dev-2.
    assert block["users"] == [{"sid": SID_ONE, "account": ACCOUNT_ONE}]
    other = await _block("dev-2")
    assert other["users"] == [{"sid": SID_THREE, "account": ACCOUNT_THREE}]
    assert SID_THREE not in json.dumps(block) and SID_ONE not in json.dumps(other)


@pytest.mark.asyncio
async def test_sc_t12_a_service_sid_in_session_users_is_dropped(box) -> None:
    # Stored before the server-side filter existed, or written by hand: still never listed, even when a
    # directory user has the service account's name and no SID.
    box.endpoints.docs[0]["activity_session_users"] += [
        {"sid": "S-1-5-18", "account": "NT AUTHORITY\\SYSTEM", "session_id": 1},
        {"sid": "S-1-5-90-0-1", "account": "Window Manager\\DWM-1", "session_id": 1},
        {"sid": SID_THREE, "account": ACCOUNT_THREE, "session_id": 0},
    ]
    block = await _block("dev-1")
    assert block["users"] == [{"sid": SID_ONE, "account": ACCOUNT_ONE}]


@pytest.mark.asyncio
async def test_sc_t12_pc_with_no_enabled_user_is_armed_for_nobody(box) -> None:
    box.endpoints.docs[0]["activity_session_users"] = [{"sid": SID_TWO, "account": ACCOUNT_TWO, "session_id": 2}]
    block = await _block("dev-1")
    assert block["on"] is True and block["users"] == []


@pytest.mark.asyncio
async def test_disabled_directory_account_is_not_listed(box) -> None:
    await _seed_directory()
    snap = await dstore.load_snapshot(TENANT)
    for user in snap.users:
        if user.object_guid == "g-one":
            user.disabled = True
    await dstore.save_snapshot(TENANT, snap)
    body = await ds.build_desired_state(TENANT, "dev-1")
    assert body["activity"]["users"] == []


@pytest.mark.asyncio
async def test_fallback_netbios_sam_when_the_directory_has_no_sid(box) -> None:
    await _seed_directory(with_sids=False)
    box.endpoints.docs[0]["activity_session_users"] = [
        {"sid": SID_ONE, "account": ACCOUNT_ONE, "session_id": 2},
        # A local account of the same name on the PC is not the directory person.
        {"sid": "S-1-5-21-9-9-9-1001", "account": "PC-01\\user.three", "session_id": 3},
    ]
    body = await ds.build_desired_state(TENANT, "dev-1")
    assert body["activity"]["users"] == [{"sid": SID_ONE, "account": ACCOUNT_ONE}]


@pytest.mark.asyncio
async def test_sid_wins_over_the_name_when_the_directory_has_a_sid(box) -> None:
    box.endpoints.docs[0]["activity_session_users"] = [
        {"sid": "S-1-5-21-7-7-7-1105", "account": ACCOUNT_ONE, "session_id": 2},
    ]
    block = await _block("dev-1")
    assert block["users"] == []


@pytest.mark.asyncio
async def test_bootstrap_view_never_carries_the_block(box) -> None:
    await _seed_directory()
    body = await ds.build_desired_state(TENANT, "dev-1")
    assert body["activity"]["on"] is True
    assert "activity" not in ds.bootstrap_view(body)


# ---------------------------------------------------------------- the shared switch document


@pytest.mark.asyncio
async def test_switch_document_unknown_v_is_off(box) -> None:
    box.switches.docs = [_switch_doc(v=2)]
    assert await _block() == OFF
    assert await _switches().read_key(TENANT, "activity") is None


@pytest.mark.asyncio
async def test_switch_document_missing_v_is_off(box) -> None:
    doc = _switch_doc()
    doc.pop("v")
    box.switches.docs = [doc]
    assert await _block() == OFF


@pytest.mark.asyncio
async def test_switch_document_unknown_extra_keys_are_ignored(box) -> None:
    doc = _switch_doc(dlp_endpoint={"on": True, "anything": [1, 2]}, future_key="x")
    doc["activity"]["future_field"] = {"nested": True}
    box.switches.docs = [doc]
    block = await _block()
    assert block["on"] is True and list(block) == DS["fields"]
    assert (await _switches().read_key(TENANT, "dlp_endpoint")) == {"on": True, "anything": [1, 2]}


@pytest.mark.asyncio
async def test_switch_document_missing_is_off(box) -> None:
    box.switches.docs = []
    assert await _block() == OFF


@pytest.mark.asyncio
async def test_switch_document_store_error_is_off(box) -> None:
    box.switches.fail = True
    assert await _block() == OFF
    assert await _switches().read_key(TENANT, "activity") is None


@pytest.mark.asyncio
async def test_switch_document_no_store_is_off(box) -> None:
    box.colls.pop("endpoint_switches")
    assert await _block() == OFF


@pytest.mark.asyncio
async def test_switch_document_write_keeps_other_keys_and_refuses_unknown_v(box) -> None:
    sw = _switches()
    box.switches.docs = [_switch_doc(dlp_endpoint={"on": True})]
    await sw.set_key_paths(TENANT, "activity", {"box.on": False})
    doc = box.switches.docs[0]
    assert doc["v"] == 1 and doc["dlp_endpoint"] == {"on": True} and doc["activity"]["box"]["on"] is False
    box.switches.docs = [_switch_doc(v=2)]
    with pytest.raises(sw.SwitchStoreError):
        await sw.set_key_paths(TENANT, "activity", {"box.on": True})
    assert box.switches.docs[0]["activity"]["box"]["on"] is True  # untouched: the v:2 reader owns it
    box.switches.docs = []
    await sw.set_key_paths(TENANT, "activity", {"box.on": True})
    assert box.switches.docs == [{"tenant_id": TENANT, "v": 1, "activity": {"box": {"on": True}}}]


@pytest.mark.asyncio
async def test_switch_document_has_no_dlp_endpoint_key_of_its_own(box, trail) -> None:
    """W10 A29 adds ``dlp_endpoint`` later; AS-1 never writes it."""
    app = _app(_principal())
    with TestClient(app) as client:
        await _seed_directory()
        assert client.put("/admin/endpoint-activity/box", json={"on": True}).status_code == 200
    assert set(box.switches.docs[0]) == {"tenant_id", "v", "activity"}


# ---------------------------------------------------------------- routes


def _principal(roles: list[str] | None = None, *, api_token: bool = False) -> Identity:
    claims = {"api_token_id": "tok-1"} if api_token else {}
    user = "token:tok-1" if api_token else "root.admin"
    return Identity(tenant_id=TENANT, user_id=user, claims=claims, roles=roles or ["superadmin"])


def _app(principal: Identity) -> FastAPI:
    from sidecar.app.admin_identity import get_admin_identity

    routes = importlib.import_module("sidecar.app.endpoint_activity.routes")
    app = FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[get_admin_identity] = lambda: principal
    return app


@pytest.fixture
def trail(box, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", False)
    rows, meta = MemColl(), MemMeta()
    monkeypatch.setattr(database_mod, "admin_audit_collection", rows)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(database_mod, "background_leader", False)
    box.switches.docs = []

    async def _resolve() -> LicenseContext:
        return box.ctx["value"]

    monkeypatch.setattr(_policy(), "resolve_license_context", _resolve)
    return SimpleNamespace(rows=rows, meta=meta)


async def _intact(trail) -> None:
    rep = await audit_chain.verify_chain_report(trail.rows, meta_coll=trail.meta)
    assert (rep["status"], rep["ok"]) == ("intact", True), rep


def _activity(box) -> dict[str, Any]:
    return (box.switches.docs[0] if box.switches.docs else {}).get("activity") or {}


ROUTES = [
    ("get", "/admin/endpoint-activity", None),
    ("put", "/admin/endpoint-activity/box", {"on": True}),
    ("put", f"/admin/endpoint-activity/groups/{GROUP_SID}", {"on": True, "people_told": True}),
    ("put", "/admin/endpoint-activity/notice", {"contact": "IT desk", "lang": "en"}),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("method,path,body", ROUTES)
async def test_routes_refuse_non_superadmin(box, trail, method, path, body) -> None:
    await _seed_directory()
    for roles in (["admin"], ["soc_reader"], ["endpoint_reader"]):
        with TestClient(_app(_principal(roles))) as client:
            resp = getattr(client, method)(path, **({"json": body} if body is not None else {}))
        assert resp.status_code == 403, (roles, resp.text)
    assert trail.rows.rows == [] and box.switches.docs == []


@pytest.mark.asyncio
@pytest.mark.parametrize("method,path,body", ROUTES)
async def test_routes_refuse_an_api_token(box, trail, method, path, body) -> None:
    await _seed_directory()
    with TestClient(_app(_principal(api_token=True))) as client:
        resp = getattr(client, method)(path, **({"json": body} if body is not None else {}))
    assert resp.status_code == 403, resp.text
    assert trail.rows.rows == [] and box.switches.docs == []


@pytest.mark.asyncio
async def test_group_on_without_the_confirmation_is_422(box, trail) -> None:
    await _seed_directory()
    with TestClient(_app(_principal())) as client:
        for body in ({"on": True}, {"on": True, "people_told": False}):
            resp = client.put(f"/admin/endpoint-activity/groups/{GROUP_SID}", json=body)
            assert resp.status_code == 422, resp.text
            assert "told" in resp.text
    assert trail.rows.rows == [] and box.switches.docs == []


@pytest.mark.asyncio
async def test_unknown_body_field_is_422(box, trail) -> None:
    await _seed_directory()
    with TestClient(_app(_principal())) as client:
        resp = client.put("/admin/endpoint-activity/box", json={"on": True, "everyone": True})
    assert resp.status_code == 422
    assert trail.rows.rows == []


@pytest.mark.asyncio
async def test_no_directory_sync_refuses_with_a_plain_reason(box, trail) -> None:
    dstore.reset_memory_store()
    with TestClient(_app(_principal())) as client:
        for path, body in (
            ("/admin/endpoint-activity/box", {"on": True}),
            (f"/admin/endpoint-activity/groups/{GROUP_SID}", {"on": True, "people_told": True}),
        ):
            resp = client.put(path, json=body)
            assert resp.status_code == 409, resp.text
            detail = resp.json()["detail"]
            assert detail["code"] == "NEEDS_DIRECTORY_SYNC"
            assert "directory sync" in detail["message"].lower()
        state = client.get("/admin/endpoint-activity").json()
    assert state["directory_ready"] is False
    assert trail.rows.rows == [] and box.switches.docs == []


@pytest.mark.asyncio
async def test_install_flag_off_refuses_on_and_the_console_cannot_override(box, trail, monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "AMASTAN_ACTIVITY_SENSOR_ALLOWED", False, raising=False)
    await _seed_directory()
    with TestClient(_app(_principal())) as client:
        resp = client.put("/admin/endpoint-activity/box", json={"on": True})
        assert resp.status_code == 409 and resp.json()["detail"]["code"] == "INSTALL_FLAG_OFF"
        state = client.get("/admin/endpoint-activity").json()
    assert state["install_allowed"] is False
    assert trail.rows.rows == [] and box.switches.docs == []


@pytest.mark.asyncio
async def test_unknown_group_is_404_and_off_works_for_a_group_gone_from_the_directory(box, trail) -> None:
    await _seed_directory()
    gone = "S-1-5-21-1000000001-1000000002-1000000003-1999"
    with TestClient(_app(_principal())) as client:
        resp = client.put(f"/admin/endpoint-activity/groups/{gone}", json={"on": True, "people_told": True})
        assert resp.status_code == 404
        assert client.put(f"/admin/endpoint-activity/groups/{gone}", json={"on": False}).status_code == 200
    assert len(trail.rows.rows) == 1


@pytest.mark.asyncio
async def test_each_change_writes_exactly_one_trail_row_and_the_chain_verifies(box, trail) -> None:
    await _seed_directory()
    steps = [
        ("/admin/endpoint-activity/box", {"on": True, "reason": "pilot in finance"}, "endpoint_activity.box_switch"),
        (f"/admin/endpoint-activity/groups/{GROUP_SID}", {"on": True, "people_told": True, "reason": "works council ok"},
         "endpoint_activity.group_switch"),
        ("/admin/endpoint-activity/notice", {"contact": "IT desk, extension 1234", "lang": "fr"},
         "endpoint_activity.notice"),
        (f"/admin/endpoint-activity/groups/{GROUP_SID}", {"on": False}, "endpoint_activity.group_switch"),
        ("/admin/endpoint-activity/box", {"on": False}, "endpoint_activity.box_switch"),
    ]
    with TestClient(_app(_principal())) as client:
        for i, (path, body, action) in enumerate(steps, start=1):
            resp = client.put(path, json=body)
            assert resp.status_code == 200, resp.text
            assert len(trail.rows.rows) == i, (path, [r["action"] for r in trail.rows.rows])
            row = trail.rows.rows[-1]
            assert row["action"] == action and row["user_id"] == "root.admin"
            assert row["details"]["source_ip"]
        assert client.get("/admin/endpoint-activity").status_code == 200
    assert len(trail.rows.rows) == len(steps)  # a read writes nothing
    on_row = trail.rows.rows[1]["details"]
    assert on_row["group"] == GROUP_SID and on_row["group_name"] == "Finance"
    assert on_row["people_told"] is True and on_row["reason"] == "works council ok" and on_row["member_count"] == 3
    await _intact(trail)


@pytest.mark.asyncio
async def test_box_off_records_the_delete_choice_defaulting_to_true(box, trail) -> None:
    await _seed_directory()
    with TestClient(_app(_principal())) as client:
        assert client.put("/admin/endpoint-activity/box", json={"on": True}).status_code == 200
        assert client.put("/admin/endpoint-activity/box", json={"on": False}).status_code == 200
        row = trail.rows.rows[-1]["details"]
        assert row["on"] is False and row["delete_collected"] is True
        first = _activity(box)["box"]
        assert first["on"] is False and first["delete_collected"] is True and first["delete_requested_at"]
        assert client.put("/admin/endpoint-activity/box", json={"on": False, "delete_collected": False}).status_code == 200
    row = trail.rows.rows[-1]["details"]
    assert row["delete_collected"] is False
    later = _activity(box)["box"]
    # Unticked later does not cancel the deletion asked for before (AS-2 clears it once done).
    assert later["delete_collected"] is False and later["delete_requested_at"] == first["delete_requested_at"]
    await _intact(trail)


@pytest.mark.asyncio
async def test_group_off_delete_choice_defaults_to_false(box, trail) -> None:
    await _seed_directory()
    path = f"/admin/endpoint-activity/groups/{GROUP_SID}"
    with TestClient(_app(_principal())) as client:
        assert client.put(path, json={"on": True, "people_told": True}).status_code == 200
        assert client.put(path, json={"on": False}).status_code == 200
        assert trail.rows.rows[-1]["details"]["delete_collected"] is False
        group = _activity(box)["groups"][GROUP_SID]
        assert group["on"] is False and group.get("delete_requested_at") is None
        assert client.put(path, json={"on": False, "delete_collected": True}).status_code == 200
    assert trail.rows.rows[-1]["details"]["delete_collected"] is True
    assert _activity(box)["groups"][GROUP_SID]["delete_requested_at"]
    await _intact(trail)


@pytest.mark.asyncio
async def test_trail_down_makes_no_change(box, trail, monkeypatch) -> None:
    await _seed_directory()

    async def _down(*_a, **_k):
        raise RuntimeError("trail down")

    monkeypatch.setattr("sidecar.app.admin_audit_chain.append_admin_audit_entry", _down)
    with TestClient(_app(_principal())) as client:
        resp = client.put("/admin/endpoint-activity/box", json={"on": True})
    assert resp.status_code == 503
    assert box.switches.docs == []


@pytest.mark.asyncio
async def test_notice_version_moves_on_each_change_and_lang_is_checked(box, trail) -> None:
    await _seed_directory()
    with TestClient(_app(_principal())) as client:
        assert client.put("/admin/endpoint-activity/notice", json={"contact": "IT", "lang": "de"}).status_code == 422
        assert client.put("/admin/endpoint-activity/notice", json={"contact": "IT desk", "lang": "en"}).status_code == 200
        v1 = _activity(box)["notice"]["version"]
        assert client.put("/admin/endpoint-activity/notice", json={"contact": "IT desk 2", "lang": "ar"}).status_code == 200
    notice = _activity(box)["notice"]
    assert notice["version"] == v1 + 1 and notice["contact"] == "IT desk 2" and notice["lang"] == "ar"
    assert len(trail.rows.rows) == 2
    await _intact(trail)


@pytest.mark.asyncio
async def test_routes_turn_the_block_on_end_to_end(box, trail) -> None:
    await _seed_directory()
    with TestClient(_app(_principal())) as client:
        assert client.put("/admin/endpoint-activity/box", json={"on": True}).status_code == 200
        body = await ds.build_desired_state(TENANT, "dev-1")
        assert body["activity"] == OFF  # no group on yet
        assert client.put(f"/admin/endpoint-activity/groups/{GROUP_SID}",
                          json={"on": True, "people_told": True}).status_code == 200
        assert client.put("/admin/endpoint-activity/notice", json={"contact": "IT desk", "lang": "fr"}).status_code == 200
    block = (await ds.build_desired_state(TENANT, "dev-1"))["activity"]
    assert block["on"] is True and block["users"] == [{"sid": SID_ONE, "account": ACCOUNT_ONE}]
    assert block["notice"]["contact"] == "IT desk" and block["notice"]["lang"] == "fr"
    assert block["changed_at"].endswith("Z") and len(block["changed_at"]) == len(CHANGED_AT)


def test_router_is_mounted_on_the_control_plane() -> None:
    from sidecar.app import main as app_main

    routes = importlib.import_module("sidecar.app.endpoint_activity.routes")
    assert ("control", routes.router) in app_main.ROUTER_GROUPS


def test_no_text_names_a_country_or_its_law() -> None:
    """MARKETS: no product text, error or log line names a country or a country's law."""
    pkg = REPO / "sidecar/app/endpoint_activity"
    texts = [p.read_text() for p in sorted(pkg.glob("*.py"))] + [(REPO / "sidecar/app/endpoint_switches.py").read_text()]
    assert texts
    blob = "\n".join(texts).lower()
    for word in ("gdpr", "rgpd", "morocco", "maroc", "algeria", "tunisia", "france", "germany", "09-08", "cndp"):
        assert word not in blob, word
