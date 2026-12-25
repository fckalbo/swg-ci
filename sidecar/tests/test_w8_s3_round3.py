"""W11 slice 3, round 3 (W11 lead's round-3 items, approved by the CTO): membership, trail and loud failures.

1. In chain = full membership. The in-chain read of a picked group counts for every person, in the
   OUs or not: the group always blocks them, and allows them only when it has no truncation (its own or
   nested) and they are not disabled. Round 3b: the same rule for every member, walk-placed too.
2. ``POST /admin/directory/sync`` with a policy body: a changed policy is the same guarded admin change
   as PUT (``directory_sync_policy.updated``). No trail, no change and no sync.
3. A kept group list is visible: ``groups_kept_previous`` and ``groups_error_code`` in the result and
   the preview, and the inbox item ``identity.groups_kept_previous`` (on while kept, off after a good read).
4. A snapshot that cannot be saved fails the sync: 503 ``directory_snapshot_not_saved``,
   ``identity.sync_failed``; nothing goes to Redis and no index rebuild is asked for. Round 6b: a changed
   policy is saved first, as its own guarded change, so it stays saved (``settings_saved: true``).

The directory and the recording stores are round 2's (``test_w8_s3_round2``).
"""

from __future__ import annotations

import functools
import logging
from typing import Any

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from pymongo.errors import DocumentTooLarge, WriteError

from sidecar.app import database as database_mod
from sidecar.app.auth import Identity
from sidecar.app.directory_sync import ldap_browse
from sidecar.app.directory_sync import routes as dir_routes
from sidecar.app.directory_sync import service as dsvc
from sidecar.app.directory_sync import store as dir_store
from sidecar.app.directory_sync.models import DirectoryGroupRecord, InventoryRecord, InventorySnapshot, SyncPolicy
from sidecar.app.identity import member_index as mi
from sidecar.tests.test_w8_s3_round2 import (  # noqa: F401  (``ad`` is the fixture)
    CONTRACTORS,
    DOMAIN,
    EXTERNAL,
    STAFF,
    VPN,
    _assert_nothing_written,
    _DownColl,
    _index_from_store,
    _memory,
    _people,
    _sync,
    _user,
    ad,
)
from sidecar.tests.test_w8_s3_sync_dry_run import _RecordingCollection

VPN_SID = "S-1-5-21-1-2-3-1002"
SNAPSHOT_KEY = "swg:directory_sync:snapshot:global"
POLICY_KEY = "swg:directory_sync:policy:global"
WANT_KEY = "swg:identity:member_index:want"


def _add_person(state: dict[str, Any], guid: str, cn: str, ou: str, *, into: str, disabled: bool = False) -> None:
    state["dir"].entries_db.append(_user(guid, cn, ou, disabled=disabled))
    group = next(e for e in state["dir"].entries_db if e["dn"] == into)
    group["attrs"]["member"].append(f"CN={cn},{ou}")


# --- 1: in chain = full membership --------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r3_1_an_outside_member_of_a_fully_known_pick_gets_the_block_and_the_allow(ad) -> None:
    """frank is outside the OUs and in VPN-Users only through VPN-Contractors, a group the box did not import."""
    await _sync()
    await _index_from_store()
    frank = mi.lookup_person("global", "u-frank")
    assert frank.in_directory and frank.allows_apply is True
    assert VPN_SID in frank.groups and VPN_SID in frank.allow_groups
    vpn = mi.lookup_group("global", VPN_SID)
    assert vpn.truncated is False and "nested_truncated" not in vpn.partial_reason
    assert "u-frank" in vpn.members and "u-frank" in vpn.allow_members


@pytest.mark.asyncio
async def test_r3_1_an_outside_disabled_member_gets_the_block_only(ad) -> None:
    _add_person(ad, "u-hank", "hank", EXTERNAL, into=CONTRACTORS, disabled=True)
    await _sync()
    await _index_from_store()
    hank = mi.lookup_person("global", "u-hank")
    assert hank.reason == "disabled" and hank.in_directory is True
    assert VPN_SID in hank.groups and hank.allow_groups == () and hank.allows_apply is False
    vpn = mi.lookup_group("global", VPN_SID)
    assert "u-hank" in vpn.members and "u-hank" not in vpn.allow_members


@pytest.mark.asyncio
async def test_r3_1_an_outside_member_of_a_truncated_pick_gets_the_block_only(ad, monkeypatch) -> None:
    # VPN-Users lists four members; a member cap of 2 truncates its own list (alice and dave kept).
    monkeypatch.setattr(dsvc, "list_groups_sync", functools.partial(ldap_browse.list_groups_sync, member_cap=2))
    await _sync()
    await _index_from_store()
    vpn = mi.lookup_group("global", VPN_SID)
    assert vpn.truncated is True and vpn.allow_members == ()
    for guid in ("u-alice", "u-dave", "u-frank"):               # in the list, in the list, in chain only
        person = mi.lookup_person("global", guid)
        assert VPN_SID in person.groups and VPN_SID not in person.allow_groups


@pytest.mark.asyncio
async def test_r3_1_an_ou_person_reached_only_through_an_unimported_nested_group_gets_the_group(ad) -> None:
    _add_person(ad, "u-carol", "carol", STAFF, into=CONTRACTORS)
    result = await _sync()
    await _index_from_store()
    carol = mi.lookup_person("global", "u-carol")
    assert VPN_SID in carol.groups and VPN_SID in carol.allow_groups
    people = _people()
    assert people["u-carol"].source == "ou" and people["u-carol"].picked_by == [VPN]
    assert people["u-alice"].source == "ou" and people["u-alice"].picked_by == [VPN]   # a direct member too
    assert result.people_through_picked_groups == 3                # carol and alice are OU people, not "+N"
    # Round 3b: VPN-Contractors is a group (DN-only read), counted apart; the pick's chain covers it.
    vpn = mi.lookup_group("global", VPN_SID)
    assert vpn.members_unresolved == 0 and vpn.nested_groups_not_imported == 1 and vpn.nested_groups_covered


def _grp(cn: str, *, users: tuple[str, ...] = (), groups: tuple[str, ...] = (), truncated: bool = False) -> DirectoryGroupRecord:
    dns = [f"CN={g},OU=Groups,{DOMAIN}" for g in groups]
    return DirectoryGroupRecord(
        object_guid=f"g-{cn}", sid=f"S-1-5-21-5-{cn}", dn=f"CN={cn},OU=Groups,{DOMAIN}", cn=cn,
        member_dns=dns, member_user_guids=list(users), member_count=6000 if truncated else len(users) + len(dns),
        truncated=truncated,
    )


def _person(guid: str, *, picked: tuple[str, ...] = (), outside: bool = False, disabled: bool = False) -> InventoryRecord:
    ou = EXTERNAL if outside else STAFF
    return InventoryRecord(
        object_guid=guid, kind="user", name=guid, ou_dn=ou, last_seen="t", samaccountname=guid, disabled=disabled,
        source="picked_group" if outside else "ou", picked_by=[f"CN={g},OU=Groups,{DOMAIN}" for g in picked],
        dn=f"CN={guid},{ou}" if outside else "",
    )


def test_r3_1_no_allow_ever_comes_from_a_truncated_path() -> None:
    """Apps (picked) holds d, the truncated Huge (t1) and the clean Clean (c1); p_out and p_ou are in Apps
    only in chain. Big (picked) is truncated itself and holds b1 and, in chain, b_out."""
    users = [
        _person("d", picked=("Apps",)), _person("c1", picked=("Apps",)), _person("t1", picked=("Apps",)),
        _person("p_ou", picked=("Apps",)), _person("p_out", picked=("Apps",), outside=True),
        _person("b1", picked=("Big",)), _person("b_out", picked=("Big",), outside=True),
    ]
    groups = [_grp("Apps", users=("d",), groups=("Huge", "Clean")), _grp("Huge", users=("t1",), truncated=True),
              _grp("Clean", users=("c1",)), _grp("Big", users=("b1",), truncated=True)]
    doc = mi.build_index_doc("global", InventorySnapshot(users=users, synced_at="t"), groups, generation=1, built_at="t")
    apps, huge, clean, big = (f"S-1-5-21-5-{cn}" for cn in ("Apps", "Huge", "Clean", "Big"))
    # W11 round 4: the v2 index stores members and flags; these are the round-3 views derived from them.
    index = mi.MemberIndex.from_doc(doc)
    assert {g: list(v) for g, v in index.memberships().items()} == {
        "b1": [big], "b_out": [big], "c1": sorted([apps, clean]), "d": [apps], "p_ou": [apps], "p_out": [apps],
        "t1": sorted([apps, huge]),
    }
    # Round 3b (CTO: allows apply only when the group and every nested group are untruncated): Apps has a
    # truncated nested group, so it allows nobody, walk-placed (d, c1) or in chain. Clean is whole and
    # allows c1. Huge and Big are truncated: no allows at all.
    assert {g: list(v) for g, v in index.allow_memberships().items()} == {
        "b1": [], "b_out": [], "c1": [clean], "d": [], "p_ou": [], "p_out": [], "t1": [],
    }


# --- 2: a manual sync's policy change is the guarded PUT change ---------------------------------------


_CHANGE = {
    "ou_dns_added": [], "ou_dns_removed": [], "group_dns_added": [VPN], "group_dns_removed": [],
    "include_before": {"users": True, "computers": True, "groups": True},
    "include_after": {"users": True, "computers": True, "groups": True},
}


@pytest.mark.asyncio
async def test_r3_2_a_manual_sync_that_changes_the_policy_writes_the_policy_row(ad) -> None:
    result = await _sync()                       # the saved policy has no picks; this body picks VPN-Users
    rows = ad["trail"].rows
    assert [(r["action"], r["user_id"], r["tenant_id"]) for r in rows] == [
        ("directory_sync_policy.updated", "ana", "global")] * 2
    assert rows[0]["details"] == {**_CHANGE, "source_ip": "unknown", "state": "started"}
    assert rows[1]["details"] == {**_CHANGE, "source_ip": "unknown", "state": "completed"}
    assert (await dir_store.load_policy("global")).selected_group_dns == [VPN]
    assert result.users_imported == 5


def test_r3_2_the_route_gives_the_row_its_source_ip(ad) -> None:
    from sidecar.app.admin_identity import get_admin_identity

    app = FastAPI()
    app.include_router(dir_routes.router)
    app.dependency_overrides[get_admin_identity] = lambda: Identity(
        tenant_id="global", user_id="ana", claims={"roles": ["admin"]}, roles=["admin"])
    r = TestClient(app).post("/admin/directory/sync", json={"selected_ou_dns": [STAFF], "selected_group_dns": [VPN]})
    assert r.status_code == 200, r.text
    assert [row["details"]["source_ip"] for row in ad["trail"].rows] == ["testclient", "testclient"]


@pytest.mark.asyncio
async def test_r3_2_no_row_when_the_policy_is_unchanged(ad) -> None:
    result = await _sync(selected_group_dns=[])  # the saved policy, as is
    assert ad["trail"].rows == []
    assert result.users_imported == 2


@pytest.mark.asyncio
async def test_r3_2_trail_down_leaves_the_policy_and_the_snapshot_unchanged(ad, monkeypatch) -> None:
    monkeypatch.setattr(database_mod, "admin_audit_collection", _DownColl())
    with pytest.raises(HTTPException) as err:
        await _sync()
    assert err.value.status_code == 503
    _assert_nothing_written(ad)                  # policy, snapshot, drift, groups, want key, generation
    assert ad["published"] == []


# --- 3: a kept group list is visible -------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r3_3_a_refused_group_read_says_the_previous_list_was_kept(ad) -> None:
    ad["dir"].refuse["ou_groups"] = ("busy", 1)
    out = (await _sync()).to_dict()
    assert out["groups_kept_previous"] is True and out["groups_error_code"] == "busy"
    assert dir_store._memory_groups["global"] == ad["memory_before"][3]["global"]
    assert "directory_groups_sync_failed" in [kw["action"] for kw in ad["audit"]]  # the audit row stays


@pytest.mark.asyncio
async def test_r3_3_a_refused_picked_group_read_names_its_ldap_result(ad) -> None:
    ad["dir"].refuse["picked_group"] = ("insufficientAccessRights", 1)
    result = await _sync(include_groups=False)
    assert result.groups_kept_previous is True and result.groups_error_code == "insufficientAccessRights"


class _SocketGone(OSError):
    """No LDAP result at all (ldap3's LDAPSocketReceiveError)."""


@pytest.mark.asyncio
async def test_r3_3_a_group_read_with_no_ldap_result_reads_other(ad) -> None:
    ad["dir"].raise_on["ou_groups"] = (_SocketGone("connection reset"), 1)
    result = await _sync()
    assert result.groups_kept_previous is True and result.groups_error_code == "other"


@pytest.mark.asyncio
async def test_r3_3_a_good_group_read_is_not_flagged(ad) -> None:
    out = (await _sync()).to_dict()
    assert out["groups_kept_previous"] is False and out["groups_error_code"] is None


@pytest.mark.asyncio
async def test_r3_3_the_preview_shows_the_same_flag(ad) -> None:
    ad["dir"].refuse["ou_groups"] = ("busy", 1)
    out = (await _sync(dry_run=True)).to_dict()
    assert out["groups_kept_previous"] is True and out["groups_error_code"] == "busy" and out["groups"] is None
    _assert_nothing_written(ad)
    ad["dir"].refuse.clear()
    out = (await _sync(dry_run=True)).to_dict()
    assert out["groups_kept_previous"] is False and out["groups_error_code"] is None


@pytest.mark.asyncio
async def test_r3_3_a_lost_group_failure_audit_row_is_logged_not_dropped(ad, monkeypatch, caplog) -> None:
    ad["dir"].refuse["ou_groups"] = ("busy", 1)

    async def _audit(*_a, **kw):
        if kw.get("action") == "directory_groups_sync_failed":
            raise RuntimeError("audit store down")
        ad["audit"].append(kw)

    monkeypatch.setattr(dsvc, "append_admin_audit_entry", _audit)
    with caplog.at_level(logging.WARNING, logger=dsvc.logger.name):
        result = await _sync()
    assert result.groups_kept_previous is True
    assert "group failure audit row not written" in caplog.text


# --- 4: a snapshot that cannot be saved fails the sync --------------------------------------------------


class _SnapshotWillNotSave(_RecordingCollection):
    def __init__(self, name: str, writes: list, error: Exception) -> None:
        super().__init__(name, writes)
        self.error = error

    async def update_one(self, *args, **kwargs):
        if self.name == dir_store.SNAPSHOT_COLLECTION:
            raise self.error
        return await super().update_one(*args, **kwargs)


_NOT_SAVED = {"code": "directory_snapshot_not_saved", "settings_saved": False,
              "message": "Could not save the directory import, so the previous import stays in use. "
                         "Check the database on Service status, then run the sync again."}
# Round 6b: the sync saved its changed policy first (its own guarded change), then the snapshot failed.
_NOT_SAVED_SETTINGS_SAVED = {
    "code": "directory_snapshot_not_saved", "settings_saved": True,
    "message": "The directory sync settings were saved, but this import was not, so the previous import stays "
               "in use. Check the database on Service status, then run the sync again."}


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["policy-change", "same-policy", "auto"])
@pytest.mark.parametrize(
    "error",
    [DocumentTooLarge("BSON document too large (24000000 bytes)"), WriteError("write failed", 2)],
    ids=["DocumentTooLarge", "WriteError"],
)
async def test_r3_4_a_snapshot_mongo_will_not_take_fails_the_sync(ad, monkeypatch, error, how) -> None:
    monkeypatch.setattr(database_mod, "authenticated_collection",
                        lambda name: _SnapshotWillNotSave(name, ad["mongo_writes"], error))
    with pytest.raises(HTTPException) as err:
        if how == "auto":
            await dsvc.sync_now(Identity(tenant_id="global", user_id="directory-reconciler", claims={}), auto=True)
        else:
            await _sync(**({} if how == "policy-change" else {"selected_group_dns": []}))
    assert err.value.status_code == 503
    assert err.value.detail == (_NOT_SAVED_SETTINGS_SAVED if how == "policy-change" else _NOT_SAVED)
    keys = [w[1][0] for w in ad["redis"].writes if w[1]]
    assert SNAPSHOT_KEY not in keys and WANT_KEY not in keys
    if how == "policy-change":
        # Round 6b: only the policy was written (Mongo, then its copies); the snapshot, drift and groups stay.
        assert keys == [POLICY_KEY] and [w[0] for w in ad["mongo_writes"]] == [dir_store.POLICY_COLLECTION]
        policy, *rest = _memory()
        assert SyncPolicy.from_dict(policy["global"]).selected_group_dns == [VPN]
        assert rest == list(ad["memory_before"][1:])
    else:
        assert ad["redis"].writes == [] and ad["mongo_writes"] == []
        assert _memory() == ad["memory_before"]       # policy, snapshot, drift, groups
    assert mi.current_generation("global") == 7 and ad["compiled"] == 0
    assert [(e, f.get("active")) for e, f in ad["published"]] == [("identity.sync_failed", True)]
    trail = [(r["action"], r["details"]["state"]) for r in ad["trail"].rows]
    assert trail == ([("directory_sync_policy.updated", "started"), ("directory_sync_policy.updated", "completed")]
                     if how == "policy-change" else [])

@pytest.mark.asyncio
async def test_r3_3_the_inbox_item_is_on_while_the_previous_list_is_kept_and_off_after_a_good_read(ad) -> None:
    ad["dir"].refuse["ou_groups"] = ("busy", 1)
    await _sync()
    # Round 3b: the payload also says how big the kept list is, the stale limit, and a summary that is true.
    kept = ("The last sync could not read the groups (busy), so group rules use the previous list (1 group).")
    assert ("identity.groups_kept_previous", {"active": True, "groups_error_code": "busy", "groups_previous_count": 1,
                                              "max_stale_hours": 24, "summary": kept}) in ad["published"]
    ad["published"].clear()
    ad["dir"].refuse.clear()
    await _sync()
    assert ("identity.groups_kept_previous", {"active": False, "groups_error_code": "none", "groups_previous_count": 1,
                                              "max_stale_hours": 24}) in ad["published"]


@pytest.mark.asyncio
async def test_r3_3_a_dry_run_publishes_no_inbox_item(ad) -> None:
    ad["dir"].refuse["ou_groups"] = ("busy", 1)
    await _sync(dry_run=True)
    assert ad["published"] == []


@pytest.mark.asyncio
async def test_r3_3_a_failed_inbox_write_is_logged_and_the_sync_still_succeeds(ad, monkeypatch, caplog) -> None:
    ad["dir"].refuse["ou_groups"] = ("busy", 1)

    async def _publish(event_id, **fields):
        if event_id == "identity.groups_kept_previous":
            raise RuntimeError("inbox down")
        ad["published"].append((event_id, fields))

    monkeypatch.setattr(dsvc, "_publish", _publish)
    with caplog.at_level(logging.WARNING, logger=dsvc.logger.name):
        result = await _sync()
    assert result.groups_kept_previous is True
    assert "groups_kept_previous notification failed" in caplog.text
