"""W11 slice 3, round 3b (the lead's items 2, 2', 3, 4, 5 and the picked flag; CTO conditions included).

Item 2 / 2': ``members_unresolved`` is true for the console.

* One DN-only paged read of the domain's groups, ``(objectCategory=group)`` with attributes ``1.1``, runs
  only when a group has a member DN that is neither a person nor an imported group.
* A member DN that read finds to be a group the box did not import is never in ``members_unresolved``: it
  is counted in ``nested_groups_not_imported``, and ``nested_groups_covered`` says whether its people are
  members (they are when the group's members come from the in-chain read: it is picked, or it nests a
  picked group whose chain holds that subgroup). ``members_unresolved`` keeps people outside the imported
  OUs, computers, contacts, foreign principals and DNs the box can't read.
* Display only: the read never changes membership, blocks or allows, and never fails the sync. Refused,
  incomplete or out of time (any page): the unclassified DNs stay in ``members_unresolved`` (the
  over-count), ``members_unresolved_exact`` is false and ``members_unresolved_inexact_reason`` names why
  (closed ``ldap_result`` set). A good read: true and null. Same LDAP time limit as the other reads.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from typing import Any

import pytest

from sidecar.app.directory_sync import ldap_browse
from sidecar.app.directory_sync import store as dir_store
from sidecar.app.directory_sync.models import DirectoryGroupRecord, InventoryRecord, InventorySnapshot
from sidecar.app.identity import member_index as mi
from sidecar.tests.test_w8_s3_round2 import (  # noqa: F401  (``ad`` is the fixture)
    CONTRACTORS,
    DOMAIN,
    EXTERNAL,
    STAFF,
    VPN,
    _group,
    _index_from_store,
    _sync,
    ad,
)

VPN_SID = "S-1-5-21-1-2-3-1002"
STAFF_ALL = f"CN=Staff-All,{STAFF}"
STAFF_ALL_SID = "S-1-5-21-1-2-3-1009"
CONTACT = f"CN=Ext Contact,{EXTERNAL}"
FSP = f"CN=S-1-5-21-9-9-9-1105,CN=ForeignSecurityPrincipals,{DOMAIN}"
GINA = f"CN=gina,{EXTERNAL}"           # a person outside the OUs and outside every pick


def _members(state: dict[str, Any], dn: str) -> list[str]:
    return next(e for e in state["dir"].entries_db if e["dn"] == dn)["attrs"]["member"]


def _add_group(state: dict[str, Any], dn: str, members: list[str], *, n: int) -> None:
    state["dir"].entries_db.append(_group(dn, members, n=n))


async def _mirror(dn: str = VPN) -> DirectoryGroupRecord:
    groups = await dir_store.list_groups("global", members=True, include_deleted=True, unbounded=True)
    return next(g for g in groups if g.dn == dn)


COUNTS = ("members_unresolved", "nested_groups_not_imported", "nested_groups_covered", "members_unresolved_exact",
          "members_unresolved_inexact_reason")


def _counts(row: Any) -> tuple:
    get = row.get if isinstance(row, dict) else lambda k: getattr(row, k)
    return tuple(get(k) for k in COUNTS)


def _group_reads(state: dict[str, Any]) -> list[dict[str, Any]]:
    return [c for c in state["dir"].calls if c["kind"] == "all_groups"]


async def _doc() -> dict[str, Any]:
    snap = await dir_store.load_snapshot("global")
    groups = await dir_store.list_groups("global", members=True, include_deleted=True, unbounded=True)
    return mi.build_index_doc("global", snap, groups, generation=9, built_at="2026-12-25T00:00:00Z")


def _rows_by_id(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Round 4: the v2 groups table is a list (a group's integer is its position)."""
    return {row["id"]: row for row in doc["groups"]}


# --- item 2 / 2': the DN-only group read and disjoint counts ------------------------------------------------


@pytest.mark.asyncio
async def test_r3b_2_a_picked_group_with_an_unimported_subgroup_is_covered_and_its_people_get_both(ad) -> None:
    await _sync()
    await _index_from_store()
    assert _counts(await _mirror()) == (0, 1, True, True, None)              # the group mirror
    vpn = mi.lookup_group("global", VPN_SID)                                   # the index
    assert _counts(vpn) == (0, 1, True, True, None)
    assert vpn.partial is False and vpn.partial_reason == []
    frank = mi.lookup_person("global", "u-frank")                             # in VPN-Users through it
    assert VPN_SID in frank.groups and VPN_SID in frank.allow_groups
    (read,) = _group_reads(ad)
    assert read["filter"] == "(objectCategory=group)" and read["attributes"] == ["1.1"]
    assert read["base"] == DOMAIN and read["scope"] == "SUBTREE" and read["paged_size"]
    (row,) = (await _sync(dry_run=True)).to_dict()["picked_groups"]           # the preview
    assert _counts(row) == (0, 1, True, True, None)


@pytest.mark.asyncio
async def test_r3b_2_an_ou_only_group_with_an_unimported_subgroup_is_not_covered(ad) -> None:
    """Staff-All is imported from the Staff OU and not picked: VPN-Contractors' people are not its members."""
    _add_group(ad, STAFF_ALL, [f"CN=alice,{STAFF}", CONTRACTORS, GINA], n=9)
    await _sync()
    await _index_from_store()
    assert _counts(await _mirror(STAFF_ALL)) == (1, 1, False, True, None)    # gina is the one unresolved
    staff_all = mi.lookup_group("global", STAFF_ALL_SID)
    assert _counts(staff_all) == (1, 1, False, True, None)
    # Round 4 item 0 (a): the uncovered subgroup makes it partial too (a label; allows unchanged).
    assert staff_all.partial_reason == ["members_unresolved", "nested_groups_not_covered"]
    frank = mi.lookup_person("global", "u-frank")                             # in VPN-Contractors
    assert STAFF_ALL_SID not in frank.groups and STAFF_ALL_SID not in frank.allow_groups
    alice = mi.lookup_person("global", "u-alice")
    assert STAFF_ALL_SID in alice.groups and STAFF_ALL_SID in alice.allow_groups


@pytest.mark.asyncio
async def test_r3b_2_the_same_ou_only_group_with_the_read_refused_keeps_the_over_count(ad) -> None:
    _add_group(ad, STAFF_ALL, [f"CN=alice,{STAFF}", CONTRACTORS, GINA], n=9)
    ad["dir"].refuse["all_groups"] = ("insufficientAccessRights", 1)
    await _sync()
    await _index_from_store()
    want = (2, 0, False, False, "insufficientAccessRights")
    assert _counts(await _mirror(STAFF_ALL)) == want
    assert _counts(mi.lookup_group("global", STAFF_ALL_SID)) == want


@pytest.mark.asyncio
async def test_r3b_2_an_ou_group_nesting_a_pick_whose_chain_holds_the_subgroup_is_covered(ad) -> None:
    """Staff-All nests VPN-Users (picked) and VPN-Contractors, which VPN-Users holds: frank is a member.
    Round 4 item 0 (c): not picked itself but its walk reaches a pick, so covered is null (may be reached)."""
    _add_group(ad, STAFF_ALL, [f"CN=alice,{STAFF}", VPN, CONTRACTORS], n=9)
    await _sync()
    await _index_from_store()
    assert _counts(mi.lookup_group("global", STAFF_ALL_SID)) == (0, 1, None, True, None)
    frank = mi.lookup_person("global", "u-frank")
    assert STAFF_ALL_SID in frank.groups and STAFF_ALL_SID in frank.allow_groups


@pytest.mark.asyncio
async def test_r3b_2_a_contact_and_a_foreign_principal_stay_unresolved(ad) -> None:
    ad["dir"].entries_db += [{"kind": "contact", "dn": CONTACT, "attrs": {"distinguishedName": CONTACT}},
                             {"kind": "fsp", "dn": FSP, "attrs": {"distinguishedName": FSP}}]
    _members(ad, VPN).extend([CONTACT, FSP])
    await _sync()
    await _index_from_store()
    assert _counts(await _mirror()) == (2, 1, True, True, None)
    vpn = mi.lookup_group("global", VPN_SID)
    assert _counts(vpn) == (2, 1, True, True, None) and vpn.partial_reason == ["members_unresolved"]


class _SocketGone(OSError):
    """No LDAP result at all (ldap3's LDAPSocketReceiveError)."""


class _ReceiveTimedOut(TimeoutError):
    """ldap3's receive timeout: LDAPSocketReceiveError merged with socket.timeout (= TimeoutError)."""


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("how", "reason"),
    [
        ("refused-first-page", "insufficientAccessRights"),
        ("refused-later-page", "busy"),
        ("socket-error", "other"),
        ("server-time-limit", "timeLimitExceeded"),       # the DC's time limit: a partial page, ldap3 says True
        ("client-receive-timeout", "timeLimitExceeded"),  # the connection's receive timeout
    ],
)
async def test_r3b_2_a_refused_group_read_keeps_the_over_count_and_never_fails_the_sync(ad, caplog, how, reason) -> None:
    directory = ad["dir"]
    if how == "refused-first-page":
        directory.refuse["all_groups"] = ("insufficientAccessRights", 1)
    elif how == "refused-later-page":
        directory.entries_db += [_group(f"CN=G{i},OU=Lots,{DOMAIN}", [], n=100 + i)
                                 for i in range(ldap_browse.PAGE_SIZE + 5)]
        directory.refuse["all_groups"] = ("busy", 2)
    elif how == "socket-error":
        directory.raise_on["all_groups"] = (_SocketGone("connection reset"), 1)
    elif how == "server-time-limit":
        directory.refuse["all_groups"] = ("timeLimitExceeded", 1)
    else:
        directory.raise_on["all_groups"] = (_ReceiveTimedOut("error receiving data: timed out"), 1)
    with caplog.at_level(logging.WARNING, logger=ldap_browse.logger.name):
        result = await _sync()
    assert result.users_imported == 5 and result.groups_kept_previous is False   # the sync succeeded
    await _index_from_store()
    want = (1, 0, True, False, reason)                                             # VPN-Contractors over-counted
    assert _counts(await _mirror()) == want
    vpn = mi.lookup_group("global", VPN_SID)
    assert _counts(vpn) == want and vpn.partial_reason == ["members_unresolved"]
    assert "members_unresolved" in caplog.text
    frank = mi.lookup_person("global", "u-frank")                                  # access unchanged
    assert VPN_SID in frank.groups and VPN_SID in frank.allow_groups
    (row,) = (await _sync(dry_run=True)).to_dict()["picked_groups"]
    assert _counts(row) == want


@pytest.mark.asyncio
async def test_r3b_2_the_group_read_keeps_the_time_limit_of_the_other_reads(ad) -> None:
    await _sync()
    assert _group_reads(ad)
    assert {c["time_limit"] for c in ad["dir"].calls} == {15}


@pytest.mark.asyncio
async def test_r3b_2_no_unknown_member_dn_means_no_extra_search(ad) -> None:
    _members(ad, VPN).remove(CONTRACTORS)
    await _sync()
    assert _group_reads(ad) == []
    assert _counts(await _mirror()) == (0, 0, True, True, None)


@pytest.mark.asyncio
async def test_r3b_2_policy_is_identical_with_the_read_on_and_off(ad) -> None:
    _add_group(ad, STAFF_ALL, [f"CN=alice,{STAFF}", CONTRACTORS, GINA], n=9)
    await _sync()
    on = await _doc()
    ad["dir"].refuse["all_groups"] = ("insufficientAccessRights", 1)
    await _sync()
    off = await _doc()
    assert _rows_by_id(on)[VPN_SID]["members_unresolved_exact"] is True
    assert _rows_by_id(off)[VPN_SID]["members_unresolved_exact"] is False
    # Round 4 (v2): the people table holds the logins and disabled flags; memberships and allows derive.
    for key in ("people", "domains", "members"):
        assert on[key] == off[key], key
    on_index, off_index = mi.MemberIndex.from_doc(on), mi.MemberIndex.from_doc(off)
    assert on_index.memberships() == off_index.memberships()
    assert on_index.allow_memberships() == off_index.allow_memberships()
    assert on_index.sam_by_domain == off_index.sam_by_domain
    flags = ("truncated", "nested_truncated", "member_count", "members_known")
    assert {g: [m[f] for f in flags] for g, m in _rows_by_id(on).items()} == {
        g: [m[f] for f in flags] for g, m in _rows_by_id(off).items()}


def test_r3b_2_an_older_mirror_reads_the_new_fields_safely() -> None:
    old = DirectoryGroupRecord.from_dict({"object_guid": "g", "sid": "s", "dn": VPN, "cn": "VPN-Users"})
    assert (old.members_unresolved, old.nested_groups_not_imported, old.nested_groups_covered) == (0, 0, False)
    assert old.members_unresolved_exact is None and old.members_unresolved_inexact_reason is None
    assert old.nested_group_dns_not_imported == []
    again = DirectoryGroupRecord.from_dict(old.to_dict())
    assert _counts(again) == _counts(old)


@pytest.mark.asyncio
async def test_r3b_2_the_console_group_rows_carry_the_counts_and_no_names(ad) -> None:
    from sidecar.app.directory_sync import service as dsvc

    await _sync()
    (row,) = [r for r in await dsvc.list_directory_groups("global") if r["dn"] == VPN]
    assert _counts(row) == (0, 1, True, True, None)
    assert "nested_group_dns_not_imported" not in row


# --- item 5: one truncation rule for every member ---------------------------------------------------------

READ_AT = "2026-12-24T11:00:00Z"
LOOK_AT = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)


def _rec(cn: str, *, users: tuple[str, ...] = (), groups: tuple[str, ...] = (), truncated: bool = False,
         synced_at: str | None = READ_AT) -> DirectoryGroupRecord:
    dns = [f"CN={g},OU=Groups,{DOMAIN}" for g in groups]
    return DirectoryGroupRecord(
        object_guid=f"g-{cn}", sid=f"S-1-5-21-5-{cn}", dn=f"CN={cn},OU=Groups,{DOMAIN}", cn=cn,
        member_dns=dns, member_user_guids=list(users), member_count=6000 if truncated else len(users) + len(dns),
        truncated=truncated, synced_at=synced_at or "",
    )


def _who(guid: str, *, picked: tuple[str, ...] = ()) -> InventoryRecord:
    return InventoryRecord(object_guid=guid, kind="user", name=guid, ou_dn=STAFF, last_seen="t", samaccountname=guid,
                           picked_by=[f"CN={g},OU=Groups,{DOMAIN}" for g in picked])


def _serve(users: list[InventoryRecord], groups: list[DirectoryGroupRecord], *, synced_at: str = READ_AT) -> dict:
    mi.reset_for_tests()
    doc = mi.build_index_doc("global", InventorySnapshot(users=users, synced_at=synced_at), groups, generation=1,
                             built_at="t")
    mi._cache["global"] = mi.MemberIndex.from_doc(doc)  # noqa: SLF001
    return doc


def _sid(cn: str) -> str:
    return f"S-1-5-21-5-{cn}"


@pytest.mark.parametrize("picked", [False, True], ids=["ou-only", "picked"])
def test_r3b_5_a_truncated_nested_group_means_the_group_allows_nobody(picked: bool) -> None:
    """Parent holds u1 and the truncated Huge (u2); picked, the in-chain read also finds u1 and u2."""
    pick = ("Parent",) if picked else ()
    _serve([_who("u1", picked=pick), _who("u2", picked=pick)],
           [_rec("Parent", users=("u1",), groups=("Huge",)), _rec("Huge", users=("u2",), truncated=True)])
    parent = mi.lookup_group("global", _sid("Parent"), now=LOOK_AT)
    assert parent.truncated is False and parent.partial_reason == ["nested_truncated"]
    assert parent.allows_grant is False and parent.allow_members == () and set(parent.members) == {"u1", "u2"}
    for guid in ("u1", "u2"):                       # a direct member and the truncated subgroup's own member
        who = mi.lookup_person("global", guid, now=LOOK_AT)
        assert _sid("Parent") in who.groups and _sid("Parent") not in who.allow_groups, guid
    assert _sid("Huge") not in mi.lookup_person("global", "u2", now=LOOK_AT).allow_groups


def test_r3b_5_a_whole_group_still_allows_its_members() -> None:
    _serve([_who("u1"), _who("u2")], [_rec("Parent", users=("u1",), groups=("Clean",)), _rec("Clean", users=("u2",))])
    parent = mi.lookup_group("global", _sid("Parent"), now=LOOK_AT)
    assert parent.allows_grant is True and set(parent.allow_members) == {"u1", "u2"}


# --- item 3: a group's own last good read goes stale -----------------------------------------------------

HOURS_AGO_25 = "2026-12-23T11:00:00Z"   # LOOK_AT - 25 h
STALE_OFF = {"active": False, "groups_stale": 0, "oldest_group_synced_at": None, "max_stale_hours": 24}


def test_r3b_3_people_synced_now_with_groups_read_25h_ago_get_no_allows_and_keep_blocks() -> None:
    _serve([_who("u1")], [_rec("Parent", users=("u1",), synced_at=HOURS_AGO_25)], synced_at=READ_AT)
    u1 = mi.lookup_person("global", "u1", now=LOOK_AT)
    assert u1.allows_apply is True                                     # the people list is fresh
    assert _sid("Parent") in u1.groups and _sid("Parent") not in u1.allow_groups
    parent = mi.lookup_group("global", _sid("Parent"), now=LOOK_AT)
    assert parent.stale is True and parent.allows_grant is False and parent.allow_members == ()
    assert parent.members == ("u1",)
    status = mi.status("global", now=LOOK_AT)
    assert (status["groups_stale"], status["oldest_group_synced_at"], status["max_stale_hours"]) == (
        1, HOURS_AGO_25, 24)


def test_r3b_3_a_group_with_no_synced_at_gives_no_allows_and_no_oldest_time() -> None:
    _serve([_who("u1")], [_rec("Parent", users=("u1",), synced_at=None), _rec("Other", users=("u1",),
                                                                              synced_at=HOURS_AGO_25)])
    u1 = mi.lookup_person("global", "u1", now=LOOK_AT)
    assert set(u1.groups) == {_sid("Parent"), _sid("Other")} and u1.allow_groups == ()
    status = mi.status("global", now=LOOK_AT)
    assert status["groups_stale"] == 2 and status["oldest_group_synced_at"] is None


def test_r3b_3_a_good_group_read_restores_the_allows() -> None:
    _serve([_who("u1")], [_rec("Parent", users=("u1",), synced_at=HOURS_AGO_25)])
    assert mi.lookup_person("global", "u1", now=LOOK_AT).allow_groups == ()
    _serve([_who("u1")], [_rec("Parent", users=("u1",), synced_at=READ_AT)])
    assert mi.lookup_person("global", "u1", now=LOOK_AT).allow_groups == (_sid("Parent"),)
    assert mi.status("global", now=LOOK_AT)["groups_stale"] == 0


@pytest.fixture
def leader(monkeypatch: pytest.MonkeyPatch):
    from sidecar.app import database as database_mod

    notified: list[tuple[str, dict[str, Any]]] = []

    async def _notify(event_id, **fields):
        notified.append((event_id, fields))

    monkeypatch.setattr(database_mod, "background_leader", True)
    monkeypatch.setattr(database_mod, "shutdown_event", None)  # an earlier lifespan teardown may have set it
    monkeypatch.setattr(mi, "_publish", _notify, raising=False)
    yield notified
    mi.reset_for_tests()


@pytest.mark.asyncio
async def test_r3b_3_a_group_crossing_the_limit_with_no_sync_turns_the_item_on(leader) -> None:
    _serve([_who("u1")], [_rec("Parent", users=("u1",), synced_at=READ_AT)])
    await mi.stale_groups_tick(now=LOOK_AT)
    await mi.stale_groups_tick(now=LOOK_AT)                            # unchanged: published once
    assert leader == [("identity.groups_stale", STALE_OFF)]
    later = datetime(2026, 12, 25, 11, 1, tzinfo=UTC)                   # 24 h 1 min after the read
    await mi.stale_groups_tick(now=later)
    assert leader[-1] == ("identity.groups_stale", {"active": True, "groups_stale": 1,
                                                    "oldest_group_synced_at": READ_AT, "max_stale_hours": 24})
    _serve([_who("u1")], [_rec("Parent", users=("u1",), synced_at="2026-12-25T11:00:00Z")])  # a good read
    await mi.stale_groups_tick(now=later)
    assert leader[-1] == ("identity.groups_stale", STALE_OFF)


@pytest.mark.asyncio
async def test_r3b_3_a_failed_publish_is_logged_and_the_leader_loop_goes_on(leader, monkeypatch, caplog) -> None:
    from sidecar.app import database as database_mod

    _serve([_who("u1")], [_rec("Parent", users=("u1",), synced_at=None)])
    passes: list[int] = []

    async def _down(event_id, **fields):
        passes.append(1)
        if len(passes) == 2:
            database_mod.background_leader = False                      # end the loop after two passes
        raise RuntimeError("inbox down")

    monkeypatch.setattr(mi, "_publish", _down)
    monkeypatch.setattr(database_mod, "redis_client", None)             # leader_tick has nothing to build
    monkeypatch.setattr(mi, "BUILD_POLL_SECONDS", 0)
    with caplog.at_level(logging.WARNING, logger=mi.logger.name):
        await asyncio.wait_for(mi.member_index_leader_task(), timeout=5)
    assert len(passes) == 2                                             # not recorded as sent: tried again
    assert "groups_stale notification failed" in caplog.text


VPN_PRE_3B = {  # a group mirror document written before round 3b: no synced_at, no count fields
    "object_guid": "guid-VPN-Users", "sid": VPN_SID, "dn": VPN, "cn": "VPN-Users", "samaccountname": "VPN-Users",
    "group_scope": "global", "member_dns": [f"CN=alice,{STAFF}"], "member_user_guids": ["u-alice"],
    "member_count": 1, "truncated": False, "source_idp": "ldap", "sync_error": None, "deleted_in_ad_at": None,
    "tenant_id": "global",
}


@pytest.mark.asyncio
async def test_r3b_3_an_upgraded_mirror_with_no_synced_at_gives_no_allows_until_a_good_group_read(ad) -> None:
    from sidecar.app.directory_sync import service as dsvc

    dir_store._memory_groups["global"] = [dict(VPN_PRE_3B)]
    ad["groups_docs"].append(dict(VPN_PRE_3B))                         # round 5: the Mongo document itself
    ad["dir"].refuse["picked_group"] = ("busy", 1)                     # the group read fails: the list is kept
    result = await _sync()
    assert result.groups_kept_previous is True
    await _index_from_store()
    alice = mi.lookup_person("global", "u-alice")
    assert alice.allows_apply is True and VPN_SID in alice.groups and VPN_SID not in alice.allow_groups
    assert ("identity.groups_stale", {"active": True, "groups_stale": 1, "oldest_group_synced_at": None,
                                      "max_stale_hours": 24}) in ad["published"]
    (row,) = await dsvc.list_directory_groups("global")
    assert row["synced_at"] == "" and row["stale"] is True and row["max_stale_hours"] == 24
    extras = await dsvc.status_extras("global")
    assert (extras["groups_stale"], extras["oldest_group_synced_at"], extras["max_stale_hours"]) == (1, None, 24)
    ad["dir"].refuse.clear()
    ad["published"].clear()
    await _sync()                                                       # the first good group read
    await _index_from_store()
    alice = mi.lookup_person("global", "u-alice")
    assert VPN_SID in alice.groups and VPN_SID in alice.allow_groups
    assert ("identity.groups_stale", STALE_OFF) in ad["published"]
    (row,) = await dsvc.list_directory_groups("global")
    assert row["synced_at"] and row["stale"] is False


@pytest.mark.asyncio
async def test_r3b_3_a_failed_groups_stale_publish_is_logged_and_the_sync_succeeds(ad, monkeypatch, caplog) -> None:
    from sidecar.app.directory_sync import service as dsvc

    async def _publish(event_id, **fields):
        if event_id == "identity.groups_stale":
            raise RuntimeError("inbox down")
        ad["published"].append((event_id, fields))

    monkeypatch.setattr(dsvc, "_publish", _publish)
    with caplog.at_level(logging.WARNING, logger=dsvc.logger.name):
        result = await _sync()
    assert result.users_imported == 5
    assert "groups_stale notification failed" in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(("raw", "hours"), [("48", 48), ("after lunch", 24)])
async def test_r3b_3_max_stale_hours_is_the_resolved_setting(ad, monkeypatch, raw, hours) -> None:
    from sidecar.app import config as config_mod
    from sidecar.app.directory_sync import service as dsvc

    monkeypatch.setattr(config_mod, "GROUP_POLICY_MAX_STALE_HOURS", config_mod.parse_group_policy_max_stale_hours(raw))
    await _sync()
    await _index_from_store()
    assert mi.status("global")["max_stale_hours"] == hours
    assert {r["max_stale_hours"] for r in await dsvc.list_directory_groups("global")} == {hours}
    assert (await dsvc.status_extras("global"))["max_stale_hours"] == hours
    (_, fields), = [p for p in ad["published"] if p[0] == "identity.groups_stale"]
    assert fields["max_stale_hours"] == hours


def test_r3b_3_the_groups_stale_item_is_a_warning_with_no_names() -> None:
    from sidecar.app.notifications.catalog import Severity, get_entry, render_summary

    assert get_entry("identity.groups_stale").default_severity == Severity.WARNING
    text = render_summary("identity.groups_stale", {"groups_stale": 3, "oldest_group_synced_at": None,
                                                     "max_stale_hours": 24})
    assert text == "Directory groups out of date: 3 not read in the last 24 h"


# --- item 4: a first sync with no previous group list -----------------------------------------------------

NO_LIST = "The sync could not read the groups, and there is no earlier group list, so no group rules apply yet."


@pytest.mark.asyncio
@pytest.mark.parametrize("dry_run", [False, True], ids=["sync", "dry-run"])
async def test_r3b_4_a_failed_group_read_with_no_previous_list_keeps_nothing(ad, dry_run) -> None:
    dir_store._memory_groups["global"] = []
    ad["dir"].refuse["picked_group"] = ("busy", 1)
    out = (await _sync(dry_run=dry_run)).to_dict()
    assert (out["groups_kept_previous"], out["groups_error_code"], out["groups_previous_count"], out["max_stale_hours"]) == (
        False, "busy", 0, 24)
    if not dry_run:
        assert ("identity.groups_kept_previous", {"active": True, "groups_error_code": "busy",
                                                  "groups_previous_count": 0, "max_stale_hours": 24,
                                                  "summary": NO_LIST}) in ad["published"]


@pytest.mark.asyncio
@pytest.mark.parametrize("dry_run", [False, True], ids=["sync", "dry-run"])
async def test_r3b_4_a_failed_group_read_with_a_previous_list_keeps_it(ad, dry_run) -> None:
    ad["dir"].refuse["picked_group"] = ("busy", 1)                      # the fixture's mirror: Finance
    out = (await _sync(dry_run=dry_run)).to_dict()
    assert (out["groups_kept_previous"], out["groups_error_code"], out["groups_previous_count"], out["max_stale_hours"]) == (
        True, "busy", 1, 24)
    if not dry_run:
        (fields,) = [f for e, f in ad["published"] if e == "identity.groups_kept_previous"]
        assert fields["summary"] != NO_LIST and "previous list (1 group)" in fields["summary"]


@pytest.mark.asyncio
async def test_r3b_4_a_good_group_read_reports_the_previous_count_too(ad) -> None:
    out = (await _sync()).to_dict()
    assert (out["groups_kept_previous"], out["groups_error_code"], out["groups_previous_count"]) == (False, None, 1)


def test_r3b_4_the_inbox_text_never_claims_a_previous_list_itself() -> None:
    from sidecar.app.notifications import inbox
    from sidecar.app.notifications.catalog import render_summary

    title, todo = inbox.guidance("identity.groups_kept_previous")
    assert title == "Directory groups not updated" and "use the previous list" not in todo
    assert render_summary("identity.groups_kept_previous", {"groups_error_code": "busy"}) == (
        "Directory groups not updated (busy)")


@pytest.mark.asyncio
@pytest.mark.parametrize(("raw", "hours"), [("48", 48), ("after lunch", 24)])
async def test_r3b_4_the_result_preview_and_inbox_carry_the_resolved_stale_limit(ad, monkeypatch, raw, hours) -> None:
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "GROUP_POLICY_MAX_STALE_HOURS", config_mod.parse_group_policy_max_stale_hours(raw))
    ad["dir"].refuse["picked_group"] = ("busy", 1)
    assert (await _sync(dry_run=True)).to_dict()["max_stale_hours"] == hours
    assert (await _sync()).to_dict()["max_stale_hours"] == hours
    (fields,) = [f for e, f in ad["published"] if e == "identity.groups_kept_previous"]
    assert fields["max_stale_hours"] == hours


# --- the picked flag ---------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r3b_6_a_picked_group_says_so_and_unpicking_clears_it_on_the_next_sync(ad) -> None:
    from sidecar.app.directory_sync import service as dsvc

    _add_group(ad, STAFF_ALL, [f"CN=alice,{STAFF}"], n=9)                 # imported from the Staff OU
    await _sync(selected_group_dns=[VPN, STAFF_ALL.upper()])              # compared case-insensitively
    await _index_from_store()
    assert (await _mirror(VPN)).picked is True and (await _mirror(STAFF_ALL)).picked is True
    assert mi.lookup_group("global", STAFF_ALL_SID).picked is True
    await _sync(selected_group_dns=[VPN])                                 # Staff-All unpicked, still in the OU
    await _index_from_store()
    assert (await _mirror(STAFF_ALL)).picked is False and (await _mirror(VPN)).picked is True
    doc = await _doc()
    assert _rows_by_id(doc)[STAFF_ALL_SID]["picked"] is False and _rows_by_id(doc)[VPN_SID]["picked"] is True
    rows = {r["dn"]: r for r in await dsvc.list_directory_groups("global")}
    assert rows[STAFF_ALL]["picked"] is False and rows[VPN]["picked"] is True


@pytest.mark.asyncio
async def test_r3b_6_an_ou_only_group_is_not_picked(ad) -> None:
    _add_group(ad, STAFF_ALL, [f"CN=alice,{STAFF}"], n=9)
    await _sync(selected_group_dns=[])
    await _index_from_store()
    assert (await _mirror(STAFF_ALL)).picked is False
    assert mi.lookup_group("global", STAFF_ALL_SID).picked is False


def test_r3b_6_an_older_document_reads_not_picked() -> None:
    assert DirectoryGroupRecord.from_dict(dict(VPN_PRE_3B)).picked is False
    assert DirectoryGroupRecord.from_dict({**VPN_PRE_3B, "picked": True}).to_dict()["picked"] is True
    doc = {"version": mi.INDEX_VERSION, "tenant": "global", "generation": 1, "built_at": "t",
           "directory_synced_at": READ_AT, "groups": [{"id": VPN_SID, "name": "VPN-Users", "sid": VPN_SID, "dn": VPN}],
           "members": [[]]}
    mi.reset_for_tests()
    mi._cache["global"] = mi.MemberIndex.from_doc(doc)  # noqa: SLF001  (an index built before round 3b)
    assert mi.lookup_group("global", VPN_SID, now=LOOK_AT).picked is False
    mi.reset_for_tests()
