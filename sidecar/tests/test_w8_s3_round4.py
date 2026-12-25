"""W11 slice 3, round 4 (CTO RULING W11 S3 F6 DIRECTORY ENVELOPE): the compact member index v2.

Item 0 (the lead's decisions 1 and 6 from round 3b):

* (a) A group holding a group the box did not import, whose people its in-chain read does not cover, is
  partial: ``partial_reason`` gains ``nested_groups_not_covered`` (label "N nested groups not covered").
  A label only: allows_grant and the allows are unchanged.
* (b) ``identity.groups_kept_previous`` and ``identity.groups_stale`` are in the "identity" category.
* (c) ``nested_groups_covered`` has three values: true (the group is picked: its in-chain read covers every
  level), false (not picked and its walk reaches no pick: those people are not reached), null (not picked,
  but its walk reaches a pick: some of them may be reached through it). A document from before 3b reads
  false unless it is picked. (a) applies when the value is false or null.
* CTO condition: for the same index, every person's and group's verdict fields are identical with the
  label and without it, for a false and a null coverage value.
* (d) ``PARTIAL_REASONS`` is the only source of ``partial_reason`` values, a one-line literal tuple.
"""

from __future__ import annotations

import base64
import copy
import itertools
import json
import logging
import zlib
from array import array
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException

from sidecar.app import config as config_mod
from sidecar.app.directory_sync import ldap_browse
from sidecar.app.directory_sync import service as dsvc
from sidecar.app.directory_sync import store as dir_store
from sidecar.app.directory_sync.models import DirectoryGroupRecord, InventorySnapshot
from sidecar.app.identity import member_index as mi
from sidecar.app.notifications import preferences
from sidecar.tests.test_w8_s3_member_index import USERS as MI_USERS
from sidecar.tests.test_w8_s3_member_index import _as_new_worker as mi_new_worker
from sidecar.tests.test_w8_s3_member_index import _group as mi_group
from sidecar.tests.test_w8_s3_member_index import _publish as mi_publish
from sidecar.tests.test_w8_s3_member_index import box  # noqa: F401  (the fixture)
from sidecar.tests.test_w8_s3_round2 import (  # noqa: F401  (``ad`` is the fixture)
    CONTRACTORS,
    EXTERNAL,
    STAFF,
    VPN,
    _assert_nothing_written,
    _index_from_store,
    _sync,
    ad,
)
from sidecar.tests.test_w8_s3_round3b import (
    STAFF_ALL,
    STAFF_ALL_SID,
    VPN_SID,
    _add_group,
    _doc,
    _members,
    _mirror,
    _rows_by_id,
)

ALICE = f"CN=alice,{STAFF}"


# --- item 0 (a): nested_groups_not_covered is a label ------------------------------------------------------


@pytest.mark.asyncio
async def test_r4_0a_an_uncovered_unimported_subgroup_makes_the_group_partial_and_changes_no_allow(ad) -> None:
    _add_group(ad, STAFF_ALL, [ALICE, CONTRACTORS], n=9)
    await _sync()
    await _index_from_store()
    g = mi.lookup_group("global", STAFF_ALL_SID)
    assert (g.nested_groups_not_imported, g.nested_groups_covered, g.members_unresolved) == (1, False, 0)
    assert g.partial is True and g.partial_reason == ["nested_groups_not_covered"]
    assert g.partial_label == "partial: 1 nested groups not covered"
    assert g.allows_grant is True and g.allow_members == ("u-alice",)
    assert STAFF_ALL_SID in mi.lookup_person("global", "u-alice").allow_groups


@pytest.mark.asyncio
async def test_r4_0a_a_covered_subgroup_adds_no_reason(ad) -> None:
    await _sync()
    await _index_from_store()
    vpn = mi.lookup_group("global", VPN_SID)
    assert (vpn.nested_groups_not_imported, vpn.nested_groups_covered) == (1, True)
    assert vpn.partial is False and vpn.partial_reason == [] and vpn.partial_label == ""


@pytest.mark.asyncio
async def test_r4_0a_an_unclassified_subgroup_is_unresolved_not_uncovered(ad) -> None:
    _add_group(ad, STAFF_ALL, [ALICE, CONTRACTORS], n=9)
    ad["dir"].refuse["all_groups"] = ("busy", 1)
    await _sync()
    await _index_from_store()
    g = mi.lookup_group("global", STAFF_ALL_SID)
    assert g.partial_reason == ["members_unresolved"] and g.allows_grant is True


# --- item 0 (b): the identity category -------------------------------------------------------------------


@pytest.mark.parametrize("name", ["identity.groups_kept_previous", "identity.groups_stale"])
def test_r4_0b_the_round3b_identity_items_are_in_the_identity_category(name: str) -> None:
    assert preferences.category_for(name, "warning") == "identity"
    assert preferences.category_for(name, "critical") == "identity"


# --- item 0 (c): nested_groups_covered is true, false or null ---------------------------------------------

MID = f"CN=Mid,{EXTERNAL}"            # not imported
DEEP = f"CN=Deep,{EXTERNAL}"          # not imported; under VPN-Users only through Mid
GINA = f"CN=gina,{EXTERNAL}"


@pytest.mark.asyncio
async def test_r4_0c_an_ou_group_whose_walk_reaches_a_pick_is_null_and_policy_reaches_the_people(ad) -> None:
    """Staff-All (OU, not picked) holds VPN-Users (picked) and Deep, which VPN-Users holds through Mid."""
    _add_group(ad, DEEP, [GINA], n=11)
    _add_group(ad, MID, [DEEP], n=12)
    _members(ad, VPN).append(MID)
    _add_group(ad, STAFF_ALL, [ALICE, VPN, DEEP], n=9)
    await _sync()
    await _index_from_store()
    g = mi.lookup_group("global", STAFF_ALL_SID)
    assert (g.nested_groups_not_imported, g.nested_groups_covered) == (1, None)
    assert "nested_groups_not_covered" in g.partial_reason and g.allows_grant is True
    gina = mi.lookup_person("global", "u-gina")                 # through VPN-Users' chain
    assert STAFF_ALL_SID in gina.groups and STAFF_ALL_SID in gina.allow_groups
    assert (await _mirror(STAFF_ALL)).nested_groups_covered is None
    rows = {r["dn"]: r for r in await dsvc.list_directory_groups("global")}
    assert rows[STAFF_ALL]["nested_groups_covered"] is None and rows[VPN]["nested_groups_covered"] is True
    assert _rows_by_id(await _doc())[STAFF_ALL_SID]["nested_groups_covered"] is None


@pytest.mark.asyncio
async def test_r4_0c_an_ou_group_with_no_pick_in_its_walk_is_false_and_policy_does_not_reach_them(ad) -> None:
    _add_group(ad, STAFF_ALL, [ALICE, CONTRACTORS], n=9)
    await _sync()
    await _index_from_store()
    assert mi.lookup_group("global", STAFF_ALL_SID).nested_groups_covered is False
    frank = mi.lookup_person("global", "u-frank")               # in VPN-Contractors
    assert STAFF_ALL_SID not in frank.groups and STAFF_ALL_SID not in frank.allow_groups


@pytest.mark.asyncio
async def test_r4_0c_a_picked_group_is_true(ad) -> None:
    await _sync()
    await _index_from_store()
    assert mi.lookup_group("global", VPN_SID).nested_groups_covered is True
    (row,) = (await _sync(dry_run=True)).to_dict()["picked_groups"]
    assert row["nested_groups_covered"] is True


def test_r4_0c_a_document_from_before_3b_reads_false_unless_picked() -> None:
    base = {"object_guid": "g", "sid": "s", "dn": VPN, "cn": "VPN-Users"}
    assert DirectoryGroupRecord.from_dict(base).nested_groups_covered is False
    assert DirectoryGroupRecord.from_dict({**base, "picked": True}).nested_groups_covered is True
    assert DirectoryGroupRecord.from_dict({**base, "nested_groups_covered": None}).nested_groups_covered is None
    assert DirectoryGroupRecord.from_dict({**base, "nested_groups_covered": None}).to_dict()["nested_groups_covered"] is None
    doc = {"version": mi.INDEX_VERSION, "tenant": "global", "generation": 1, "built_at": "t",
           "directory_synced_at": "2026-12-24T11:00:00Z",
           "groups": [{"id": "s1", "name": "Old", "sid": "s1", "dn": VPN, "nested_groups_not_imported": 1},
                      {"id": "s2", "name": "OldPick", "sid": "s2", "dn": STAFF_ALL, "picked": True,
                       "nested_groups_not_imported": 1}],
           "members": [[], []]}
    mi.reset_for_tests()
    mi._cache["global"] = mi.MemberIndex.from_doc(doc)  # noqa: SLF001
    assert mi.lookup_group("global", "s1").nested_groups_covered is False
    assert mi.lookup_group("global", "s2").nested_groups_covered is True
    mi.reset_for_tests()


# --- item 0, CTO condition: the label changes no verdict ---------------------------------------------------

LOOK_AT = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
LABEL_ONLY = {"partial", "partial_reason", "partial_label", "nested_groups_covered"}


def _without_the_label(index: mi.MemberIndex) -> mi.MemberIndex:
    """The same index with every group covered, so no group carries nested_groups_not_covered."""
    plain = copy.deepcopy(index)
    for meta in plain.groups.values():
        meta["nested_groups_covered"] = True
    return plain


async def _verdicts(index: mi.MemberIndex) -> tuple[dict, dict]:
    mi._cache["global"] = index  # noqa: SLF001
    snap = await dir_store.load_snapshot("global")
    people = {u.object_guid: asdict(mi.lookup_person("global", u.object_guid, now=LOOK_AT)) for u in snap.users}
    groups = {}
    for g in await dir_store.list_groups("global", members=False, include_deleted=True, unbounded=True):
        look = asdict(mi.lookup_group("global", g.sid or g.object_guid, now=LOOK_AT))
        groups[g.dn] = look
    return people, groups


async def _staff_all_not_covered(ad) -> None:  # noqa: ANN001
    _add_group(ad, STAFF_ALL, [ALICE, CONTRACTORS], n=9)


async def _staff_all_reaches_a_pick(ad) -> None:  # noqa: ANN001
    _add_group(ad, DEEP, [GINA], n=11)
    _add_group(ad, MID, [DEEP], n=12)
    _members(ad, VPN).append(MID)
    _add_group(ad, STAFF_ALL, [ALICE, VPN, DEEP], n=9)


@pytest.mark.asyncio
@pytest.mark.parametrize(("setup", "coverage"), [(_staff_all_not_covered, False), (_staff_all_reaches_a_pick, None)],
                         ids=["false", "null"])
async def test_r4_0_cto_nested_groups_not_covered_changes_no_allow_and_no_block(ad, setup, coverage) -> None:
    await setup(ad)
    await _sync()
    await _index_from_store()
    labelled = mi._cache["global"]  # noqa: SLF001
    people_on, groups_on = await _verdicts(labelled)
    people_off, groups_off = await _verdicts(_without_the_label(labelled))
    # The label is really there with it and gone without it (the comparison is not empty).
    assert groups_on[STAFF_ALL]["nested_groups_covered"] is coverage
    assert "nested_groups_not_covered" in groups_on[STAFF_ALL]["partial_reason"]
    assert all("nested_groups_not_covered" not in g["partial_reason"] for g in groups_off.values())
    # Per person: the same groups (blocks), allow groups and allows_apply.
    assert people_on == people_off and len(people_on) >= 5
    assert any(p["allow_groups"] for p in people_on.values())
    # Per group: the same members (blocks), allow_members and allows_grant; only the label fields differ.
    assert groups_on.keys() == groups_off.keys()
    for dn in groups_on:
        on, off = groups_on[dn], groups_off[dn]
        assert (on["allows_grant"], on["allow_members"], on["members"]) == (
            off["allows_grant"], off["allow_members"], off["members"]), dn
        assert {k: v for k, v in on.items() if k not in LABEL_ONLY} == {
            k: v for k, v in off.items() if k not in LABEL_ONLY}, dn
    assert groups_on[STAFF_ALL]["allows_grant"] is True and groups_on[STAFF_ALL]["allow_members"]


# --- item 0 (d): PARTIAL_REASONS is the one source -------------------------------------------------------

FOUR = ("truncated", "nested_truncated", "members_unresolved", "nested_groups_not_covered")


def test_r4_0d_partial_reasons_holds_exactly_the_four_on_one_literal_line() -> None:
    assert mi.PARTIAL_REASONS == FOUR
    lines = [ln for ln in Path(mi.__file__).read_text(encoding="utf-8").splitlines() if ln.startswith("PARTIAL_REASONS")]
    # A console vitest reads it with a regex (as w9-5-console-i18n.test.js:64 does): one line, a literal tuple.
    assert lines == ['PARTIAL_REASONS = ("truncated", "nested_truncated", "members_unresolved", "nested_groups_not_covered")']


@pytest.mark.asyncio
async def test_r4_0d_every_reason_the_lookup_can_give_is_in_partial_reasons(ad) -> None:
    await _sync()
    await _index_from_store()
    base = mi._cache["global"]  # noqa: SLF001
    seen: set[str] = set()
    for truncated, nested, unresolved, not_imported, covered in itertools.product(
        (False, True), (False, True), (0, 3), (0, 2), (True, False, None)
    ):
        index = copy.deepcopy(base)
        index.groups[VPN_SID].update(truncated=truncated, nested_truncated=nested, members_unresolved=unresolved,
                                     nested_groups_not_imported=not_imported, nested_groups_covered=covered)
        mi._cache["global"] = index  # noqa: SLF001
        reasons = mi.lookup_group("global", VPN_SID, now=LOOK_AT).partial_reason
        assert reasons == [r for r in mi.PARTIAL_REASONS if r in reasons]   # in PARTIAL_REASONS, in its order
        seen.update(reasons)
    assert seen == set(FOUR)


# --- index v2 (CTO RULING W11 S3 F6 DIRECTORY ENVELOPE) ----------------------------------------------------

GOLDEN = Path(__file__).parent / "fixtures" / "w11_s3_round3b_index_answers.json"


def _plain(obj: Any) -> Any:
    return json.loads(json.dumps(asdict(obj)))


def _replay(case: dict) -> tuple[InventorySnapshot, list[DirectoryGroupRecord]]:
    return (InventorySnapshot.from_dict(case["inputs"]["snapshot"]),
            [DirectoryGroupRecord.from_dict(g) for g in case["inputs"]["groups"]])


def _serve_v2(snap: InventorySnapshot, groups: list[DirectoryGroupRecord]) -> mi.MemberIndex:
    doc = mi.build_index_doc("global", snap, groups, generation=1, built_at="2026-12-24T00:00:00Z")
    index = mi.MemberIndex.from_value(mi.encode_index(doc))
    mi.reset_for_tests()
    mi._cache["global"] = index  # noqa: SLF001
    return index


def test_r4_v2_the_golden_answers_come_from_round_3b() -> None:
    """The golden file was written by the round-3b index (plus item 0) at 572145489, before v2."""
    cases = json.loads(GOLDEN.read_text(encoding="utf-8"))
    assert len(cases) == 9 and all(set(c) == {"inputs", "answers"} for c in cases.values())


@pytest.mark.parametrize("name", sorted(json.loads(GOLDEN.read_text(encoding="utf-8"))))
def test_r4_v2_answers_equal_round_3b_on_every_fixture(name: str) -> None:
    """Groups, allows, members, resolve_sam, partial flags and reasons, staleness and status: the v2 index
    (built, encoded and decoded) answers exactly as round 3b did, for every person, group and login."""
    case = json.loads(GOLDEN.read_text(encoding="utf-8"))[name]
    want = case["answers"]
    index = _serve_v2(*_replay(case))
    # The derived allows equal round 3's stored user_allow_groups, for every person and group.
    assert {g: list(v) for g, v in index.memberships().items()} == want["user_groups"]
    assert {g: list(v) for g, v in index.allow_memberships().items()} == want["user_allow_groups"]
    for at, answers in want["at"].items():
        now = datetime.fromisoformat(at)
        for guid, look in answers["person"].items():
            assert _plain(mi.lookup_person("global", guid, now=now)) == look, (at, guid)
        for gid, look in answers["group"].items():
            got = _plain(mi.lookup_group("global", gid, now=now))
            # W11 M6 added GroupLookup.object_guid, not a round 3b field (test_w11_s04w_person_groups.py pins it).
            assert set(got) - set(look) == {"object_guid"}, (at, gid)
            assert {k: got[k] for k in look} == look, (at, gid)
        got = mi.status("global", now=now)
        assert {k: got[k] for k in answers["status"]} == answers["status"]
        assert got["over_envelope"] is False and got["over_envelope_counts"] is None
    for domain, sam, look in want["sam"]:
        assert _plain(mi.resolve_sam("global", domain, sam)) == look, (domain, sam)
    mi.reset_for_tests()


def test_r4_v2_the_value_is_one_json_header_and_a_compressed_body() -> None:
    case = json.loads(GOLDEN.read_text(encoding="utf-8"))["records_mix"]
    snap, groups = _replay(case)
    doc = mi.build_index_doc("global", snap, groups, generation=4, built_at="2026-12-24T00:00:00Z")
    value = mi.encode_index(doc)
    head, packed = value.split("\n")
    header = json.loads(head)
    assert header == {"version": 2, "tenant": "global", "generation": 4, "built_at": "2026-12-24T00:00:00Z",
                      "directory_synced_at": snap.synced_at, "body": "zlib+base64", "body_bytes": header["body_bytes"],
                      "people": 7, "groups": 11, "memberships": mi.memberships_of(doc)}
    body = zlib.decompress(base64.b64decode(packed))
    assert len(body) == header["body_bytes"] and b"user_allow_groups" not in body   # no allow list
    back = mi.decode_index(value)
    assert {k: v for k, v in back.items() if k != "members"} == {k: v for k, v in doc.items() if k != "members"}
    assert [list(m) for m in back["members"]] == doc["members"]
    assert all(isinstance(m, array) and m.typecode == "I" for m in back["members"])
    # The tables: groups by id, people by GUID (a position is the integer), domains by name.
    assert [g["id"] for g in doc["groups"]] == sorted(g["id"] for g in doc["groups"])
    assert [p["guid"] for p in doc["people"]] == sorted(p["guid"] for p in doc["people"])
    assert set(doc["people"][0]) == {"guid", "sam", "domain", "disabled"}
    assert doc["domains"] == sorted(doc["domains"]) and doc["netbios_to_dns"] == {"corp": "corp.example",
                                                                                   "sales": "sales.corp.example"}
    assert {"id", "name", "dn", "truncated", "nested_truncated", "members_known", "member_count",
            "members_unresolved", "members_unresolved_exact", "members_unresolved_inexact_reason",
            "nested_groups_not_imported", "nested_groups_covered", "synced_at"} <= set(doc["groups"][0])


def test_r4_v2_worker_memory_is_arrays_per_person_and_per_group() -> None:
    index = _serve_v2(*_replay(json.loads(GOLDEN.read_text(encoding="utf-8"))["records_mix"]))
    assert all(isinstance(a, array) and a.typecode == "H" for a in index.person_groups)
    assert all(isinstance(a, array) and a.typecode == "I" for a in index.group_members)
    assert len(index.person_groups) == len(index.people) and len(index.group_members) == len(index.group_ids)
    mi.reset_for_tests()


def test_r4_v2_the_same_input_gives_the_same_bytes_in_any_order() -> None:
    case = json.loads(GOLDEN.read_text(encoding="utf-8"))["records_mix"]
    snap, groups = _replay(case)
    one = mi.encode_index(mi.build_index_doc("global", snap, groups, generation=2, built_at="b"))
    snap2, groups2 = _replay(case)
    snap2.users.reverse()
    groups2.reverse()
    two = mi.encode_index(mi.build_index_doc("global", snap2, groups2, generation=2, built_at="b"))
    assert one == two
    assert one != mi.encode_index(mi.build_index_doc("global", snap, groups, generation=3, built_at="b"))


@pytest.mark.parametrize("cut", ["header", "body", "counts", "trailing"])
def test_r4_v2_a_damaged_value_is_not_readable(cut: str) -> None:
    case = json.loads(GOLDEN.read_text(encoding="utf-8"))["records_mix"]
    value = mi.encode_index(mi.build_index_doc("global", *_replay(case), generation=2, built_at="b"))
    head, packed = value.split("\n")
    header = json.loads(head)
    if cut == "header":
        value = head[:-3]
    elif cut == "body":
        value = head + "\n" + packed[: len(packed) // 2]
    elif cut == "counts":
        value = json.dumps({**header, "memberships": header["memberships"] + 1}) + "\n" + packed
    else:
        raw = zlib.decompress(base64.b64decode(packed)) + b"\x00"
        value = (json.dumps({**header, "body_bytes": len(raw)}) + "\n"
                 + base64.b64encode(zlib.compress(raw)).decode())
    with pytest.raises(ValueError):
        mi.MemberIndex.from_value(value)


@pytest.mark.asyncio
async def test_r4_v2_the_leader_publishes_v2_and_a_worker_refuses_v1_keeping_its_last_good(box, caplog) -> None:
    gen = await mi_publish(MI_USERS, [mi_group("Finance", users=["u1"])])
    raw = box["redis"].kv[f"swg:identity:member_index:global:{gen}"]
    assert json.loads(raw.split("\n")[0])["version"] == 2
    with pytest.raises(ValueError):
        json.loads(raw)                                            # not a v1 JSON document
    mi_new_worker()
    assert await mi.refresh("global") is True and mi.current_generation("global") == gen
    # A v1 document as the next generation: refused; the v2 generation keeps serving.
    v1 = {"version": 1, "tenant": "global", "generation": gen + 1, "built_at": "t",
          "directory_synced_at": "2026-12-24T11:00:00Z", "groups": {}, "user_groups": {"u1": []}}
    box["redis"].kv[f"swg:identity:member_index:global:{gen + 1}"] = json.dumps(v1)
    box["redis"].kv["swg:identity:member_index:global:current"] = json.dumps({"tenant": "global", "generation": gen + 1})
    with caplog.at_level(logging.WARNING, logger=mi.__name__):
        assert await mi.refresh("global") is False
    assert mi.current_generation("global") == gen
    assert mi.lookup_person("global", "u1").groups == ("S-1-5-21-7-Finance",)
    assert "version not supported" in caplog.text
    mi_new_worker()                                                # a fresh worker: nothing loaded, v1 refused
    assert await mi.refresh("global") is False and mi.current_generation("global") is None


# --- above the envelope ------------------------------------------------------------------------------------

TRIGGERS = {
    "people": ("ENVELOPE_PEOPLE", 2),
    "groups": ("ENVELOPE_GROUPS", 1),
    "memberships": ("ENVELOPE_MEMBERSHIPS", 2),
    "index_bytes": ("ENVELOPE_BYTES", 200),
}


def _over_gauge() -> float | None:
    from prometheus_client import REGISTRY

    return REGISTRY.get_sample_value("swg_identity_member_index_over_envelope", {"tenant": "global"})


def _over_total() -> float:
    from prometheus_client import REGISTRY

    return REGISTRY.get_sample_value("swg_identity_member_index_over_envelope_refusals_total",
                                     {"tenant": "global"}) or 0.0


def _envelope_events(box) -> list[dict]:  # noqa: ANN001
    return [f for e, f in box["notified"] if e == "identity.directory_over_envelope"]


@pytest.mark.asyncio
@pytest.mark.parametrize("trigger", sorted(TRIGGERS))
async def test_r4_above_the_envelope_publishes_nothing_and_says_so_until_a_build_fits(
        box, monkeypatch, caplog, trigger) -> None:
    first = await mi_publish(MI_USERS[:1], [mi_group("Finance", users=["u1"])])
    assert first == 1 and _envelope_events(box) == [{"active": False, "people": 0, "groups": 0, "memberships": 0,
                                                     "bytes": 0, "exceeded": []}]
    pointer = box["redis"].kv["swg:identity:member_index:global:current"]
    before = _over_total()
    name, limit = TRIGGERS[trigger]
    envelope = getattr(mi, name)
    monkeypatch.setattr(mi, name, limit)
    big = [mi_group("Finance", users=["u1", "u2", "u3"]), mi_group("HR", users=["u2", "u3"])]
    with caplog.at_level(logging.ERROR, logger=mi.__name__):
        assert await mi_publish(MI_USERS, big) is None
    # Nothing published: the pointer, the generation and every worker's index are the old ones.
    assert box["redis"].kv["swg:identity:member_index:global:current"] == pointer
    assert not any(k.endswith((":2", ":3")) for k in box["redis"].kv if k.startswith("swg:identity:member_index:global:"))
    assert mi.current_generation("global") == 1 and mi.lookup_group("global", "S-1-5-21-7-HR").found is False
    assert mi.lookup_person("global", "u1").groups == ("S-1-5-21-7-Finance",)      # its blocks stay
    # The gauge, the counter, the error log, the inbox item and status(), with the counts.
    counts = {"people": 3, "groups": 2, "memberships": 5}
    assert _over_gauge() == 1.0 and _over_total() == before + 1
    assert "above the envelope" in caplog.text and trigger in caplog.text
    (event,) = _envelope_events(box)[1:]
    assert event["active"] is True and {k: event[k] for k in counts} == counts and event["bytes"] > 0
    assert trigger in event["exceeded"]
    status = mi.status("global")
    assert status["over_envelope"] is True and status["over_envelope_counts"] == {k: event[k] for k in event
                                                                                   if k != "active"}
    # Another worker sees it from the shared state (its poll) and from the event.
    mi_new_worker()
    assert mi.status("global")["over_envelope"] is False
    await mi.poll_once()
    assert mi.status("global")["over_envelope"] is True and mi.current_generation("global") == 1
    mi_new_worker()
    message = next(json.loads(m) for _c, m in reversed(box["redis"].published) if json.loads(m).get("over_envelope"))
    assert message == {"tenant": "global", "over_envelope": status["over_envelope_counts"]}
    await mi.handle_event(json.dumps(message))
    assert mi.status("global")["over_envelope"] is True
    # The next build that fits clears all of it.
    monkeypatch.setattr(mi, name, envelope)
    assert await mi_publish(MI_USERS, big) == 3
    assert _over_gauge() == 0.0 and mi.status("global")["over_envelope"] is False
    assert mi.status("global")["over_envelope_counts"] is None
    assert _envelope_events(box)[-1] == {"active": False, "people": 0, "groups": 0, "memberships": 0, "bytes": 0,
                                         "exceeded": []}
    assert "swg:identity:member_index:global:envelope" not in box["redis"].kv
    mi_new_worker()
    await mi.poll_once()
    assert mi.status("global")["over_envelope"] is False and mi.current_generation("global") == 3


@pytest.mark.asyncio
async def test_r4_above_the_envelope_with_nothing_published_yet_serves_no_index(box, monkeypatch) -> None:
    monkeypatch.setattr(mi, "ENVELOPE_PEOPLE", 1)
    assert await mi_publish(MI_USERS, [mi_group("Finance", users=["u1"])]) is None
    assert "swg:identity:member_index:global:current" not in box["redis"].kv
    status = mi.status("global")
    assert status["loaded"] is False and status["over_envelope"] is True
    assert mi.lookup_person("global", "u1").reason == "no_index"


def test_r4_the_envelope_is_the_cto_ruling() -> None:
    assert (mi.ENVELOPE_PEOPLE, mi.ENVELOPE_GROUPS, mi.ENVELOPE_MEMBERSHIPS, mi.ENVELOPE_BYTES) == (
        10_000, 2_000, 500_000, 8_000_000)
    at = mi.envelope_counts(people=10_000, groups=2_000, memberships=500_000, index_bytes=8_000_000,
                            snapshot_bytes=8_000_000)
    assert at["exceeded"] == []                                     # at the envelope is inside it
    over = mi.envelope_counts(people=10_001, groups=2_001, memberships=500_001, index_bytes=8_000_001,
                              snapshot_bytes=8_000_001)
    assert over["exceeded"] == ["people", "groups", "memberships", "index_bytes", "snapshot_bytes"]


@pytest.mark.asyncio
@pytest.mark.parametrize("dry_run", [False, True], ids=["sync", "dry-run"])
async def test_r4_a_snapshot_over_the_envelope_fails_the_sync_with_507_and_saves_nothing(ad, monkeypatch, dry_run):
    inbox: list[tuple[str, dict]] = []

    async def _inbox(event_id, **fields):
        inbox.append((event_id, fields))

    monkeypatch.setattr(mi, "_publish", _inbox)
    monkeypatch.setattr(mi, "ENVELOPE_BYTES", 300)
    with pytest.raises(HTTPException) as err:
        await _sync(dry_run=dry_run)
    assert err.value.status_code == 507
    detail = err.value.detail
    assert set(detail) == {"code", "people", "groups", "bytes", "message"}
    assert detail["code"] == "directory_over_envelope" and detail["people"] == 5 and detail["groups"] == 1
    assert detail["bytes"] > 300 and detail["message"]
    envelope_key = "swg:identity:member_index:global:envelope"
    if dry_run:
        _assert_nothing_written(ad)
        assert ad["published"] == [] and inbox == [] and mi.status("global")["over_envelope"] is False
        return
    # Nothing of the directory is written; only the over-envelope state (status on every worker) is.
    assert [w for w in ad["redis"].writes if w[1][0] not in (envelope_key, mi.CHANNEL)] == []
    ad["redis"].writes.clear()
    _assert_nothing_written(ad)
    assert ("identity.sync_failed", {"active": True, "detail": "directory_over_envelope"}) in ad["published"]
    (event,) = inbox
    assert event[0] == "identity.directory_over_envelope" and event[1]["active"] is True
    assert {k: event[1][k] for k in ("people", "groups", "bytes")} == {k: detail[k] for k in ("people", "groups", "bytes")}
    assert event[1]["memberships"] is None and event[1]["exceeded"] == ["snapshot_bytes"]
    assert mi.status("global")["over_envelope"] is True
    assert mi.status("global")["over_envelope_counts"]["exceeded"] == ["snapshot_bytes"]


@pytest.mark.asyncio
async def test_r4_a_snapshot_size_that_cannot_be_measured_refuses_the_save(ad, monkeypatch) -> None:
    def _boom(*_a, **_k):
        raise RuntimeError("bson not available")

    monkeypatch.setattr(dsvc, "snapshot_bytes", _boom)
    with pytest.raises(HTTPException) as err:
        await _sync()
    assert err.value.status_code == 503 and err.value.detail["code"] == "directory_snapshot_not_saved"
    assert ad["mongo_writes"] == []


@pytest.mark.asyncio
async def test_r4_sync_status_carries_the_envelope_state(ad) -> None:
    await _sync()
    extras = await dsvc.status_extras("global")
    assert extras["over_envelope"] is False and extras["over_envelope_counts"] is None
    mi._over_state["global"] = {"people": 10_001, "groups": 3, "memberships": 9, "bytes": 1,  # noqa: SLF001
                                "exceeded": ["people"]}
    extras = await dsvc.status_extras("global")
    assert extras["over_envelope"] is True and extras["over_envelope_counts"]["exceeded"] == ["people"]


def test_r4_the_over_envelope_item_is_in_the_catalog_the_inbox_and_the_identity_category() -> None:
    from sidecar.app.notifications.catalog import EVENT_CATALOG
    from sidecar.app.notifications.inbox import GUIDANCE

    entry = EVENT_CATALOG["identity.directory_over_envelope"]
    assert entry.summary_template.format(people=1, groups=2, memberships=3, bytes=4)
    assert "identity.directory_over_envelope" in GUIDANCE
    assert preferences.category_for("identity.directory_over_envelope", "warning") == "identity"


# --- DIRECTORY_IN_CHAIN_ALL_GROUPS and its time guard ------------------------------------------------------

OU_IN_CHAIN = "ou_group_in_chain"


def _in_chain_fake(ad, monkeypatch, *, cost: float = 0.0, page_size: int | None = None, start: float = 0.0):  # noqa: ANN001
    """The round-2 fake, telling an OU group's in-chain read (GUID only) from a pick's, on a clock that
    moves ``cost`` seconds per page of those reads."""
    conn = ad["dir"]
    clock = {"now": start}
    kind_of, rows_of, search = conn._kind, conn._rows, conn.search

    def _kind(base, filt, scope, attributes):  # noqa: ANN001
        kind = kind_of(base, filt, scope, attributes)
        return OU_IN_CHAIN if kind == "picked_group_members" and attributes == ["objectGUID"] else kind

    def _rows(kind, base, filt, scope):  # noqa: ANN001
        return rows_of("picked_group_members" if kind == OU_IN_CHAIN else kind, base, filt, scope)

    def _search(**kw):
        if _kind(kw["search_base"], kw["search_filter"], kw.get("search_scope"), kw.get("attributes")) == OU_IN_CHAIN:
            clock["now"] += cost
            if page_size and kw.get("paged_size"):
                kw["paged_size"] = page_size
        return search(**kw)

    conn._kind, conn._rows, conn.search = _kind, _rows, _search
    monkeypatch.setattr(ldap_browse, "_clock", lambda: clock["now"])
    return clock


def _ou_in_chain_reads(ad) -> list[str]:  # noqa: ANN001
    return [c["filter"] for c in ad["dir"].calls if c["kind"] == OU_IN_CHAIN]


def _ou_groups(ad, n: int) -> list[str]:  # noqa: ANN001
    """Staff-A … under Staff, each holding alice and VPN-Contractors (not imported; it holds frank)."""
    dns = [f"CN=Staff-{chr(65 + i)},{STAFF}" for i in range(n)]
    for i, dn in enumerate(reversed(dns)):                           # stored out of DN order
        _add_group(ad, dn, [ALICE, CONTRACTORS], n=20 + i)
    return dns


@pytest.mark.asyncio
async def test_r4_ic_results_and_sync_status_carry_groups_in_chain_skipped(ad) -> None:
    assert (await _sync()).to_dict()["groups_in_chain_skipped"] == 0
    assert (await _sync(dry_run=True)).to_dict()["groups_in_chain_skipped"] == 0
    assert (await dsvc.status_extras("global"))["groups_in_chain_skipped"] == 0


def test_r4_ic_the_setting_is_off_by_default_with_a_30_second_budget() -> None:
    assert config_mod.DIRECTORY_IN_CHAIN_ALL_GROUPS is False
    assert config_mod.DIRECTORY_IN_CHAIN_BUDGET_SECONDS == 30.0
    parse = config_mod.parse_in_chain_budget_seconds
    assert (parse(None), parse(""), parse("soon"), parse("0"), parse("-5"), parse("601")) == (30.0,) * 6
    assert (parse("45"), parse("0.5"), parse("600")) == (45.0, 0.5, 600.0)


@pytest.mark.asyncio
async def test_r4_ic_off_makes_no_in_chain_read_for_ou_groups_and_keeps_round_3b(ad, monkeypatch) -> None:
    _in_chain_fake(ad, monkeypatch)
    _ou_groups(ad, 3)
    result = await _sync()
    await _index_from_store()
    assert _ou_in_chain_reads(ad) == []
    assert result.groups_in_chain_skipped == 0
    look = mi.lookup_group("global", "S-1-5-21-1-2-3-1020")
    assert (look.nested_groups_covered, look.partial_reason) == (False, ["nested_groups_not_covered"])
    frank = mi.lookup_person("global", "u-frank")
    assert "S-1-5-21-1-2-3-1020" not in frank.groups               # round 3b: the walk does not reach frank
    assert all(g.in_chain_user_guids is None and not g.in_chain_skipped
               for g in await dir_store.list_groups("global", members=True, unbounded=True))


@pytest.mark.asyncio
async def test_r4_ic_on_covers_every_imported_group_under_the_one_truncation_rule(ad, monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "DIRECTORY_IN_CHAIN_ALL_GROUPS", True)
    _in_chain_fake(ad, monkeypatch)
    dns = _ou_groups(ad, 2)
    _add_group(ad, STAFF_ALL, [ALICE, CONTRACTORS], n=9)
    result = await _sync()
    await _index_from_store()
    assert result.groups_in_chain_skipped == 0
    assert len(_ou_in_chain_reads(ad)) == 3                           # one per OU-imported group, picks not again
    for sid in ("S-1-5-21-1-2-3-1009", "S-1-5-21-1-2-3-1020", "S-1-5-21-1-2-3-1021"):
        look = mi.lookup_group("global", sid)
        assert look.nested_groups_covered is True and "nested_groups_not_covered" not in look.partial_reason
        assert "u-frank" in look.members and "u-frank" in look.allow_members     # reached at every level
    frank = mi.lookup_person("global", "u-frank")
    assert STAFF_ALL_SID in frank.groups and STAFF_ALL_SID in frank.allow_groups
    erin = mi.lookup_person("global", "u-erin")                       # disabled: never an allow
    assert erin.reason == "disabled" and erin.allow_groups == ()
    assert mi.lookup_group("global", VPN_SID).nested_groups_covered is True
    rows = {r["dn"]: r for r in await dsvc.list_directory_groups("global")}
    assert all("in_chain_user_guids" not in r and "in_chain_skipped" not in r for r in rows.values())
    assert rows[dns[0]]["nested_groups_covered"] is True


@pytest.mark.asyncio
async def test_r4_ic_on_a_truncated_group_blocks_its_chain_and_allows_nobody(ad, monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "DIRECTORY_IN_CHAIN_ALL_GROUPS", True)
    monkeypatch.setitem(ldap_browse.list_groups_sync.__kwdefaults__, "member_cap", 1)
    _in_chain_fake(ad, monkeypatch)
    _add_group(ad, STAFF_ALL, [ALICE, CONTRACTORS], n=9)
    await _sync()
    await _index_from_store()
    look = mi.lookup_group("global", STAFF_ALL_SID)
    assert look.truncated is True and look.nested_groups_covered is True
    assert "u-frank" in look.members and look.allows_grant is False and look.allow_members == ()
    frank = mi.lookup_person("global", "u-frank")
    assert STAFF_ALL_SID in frank.groups and STAFF_ALL_SID not in frank.allow_groups


@pytest.mark.asyncio
async def test_r4_ic_past_the_budget_the_remaining_groups_use_the_walk_in_dn_order(ad, monkeypatch, caplog) -> None:
    monkeypatch.setattr(config_mod, "DIRECTORY_IN_CHAIN_ALL_GROUPS", True)
    monkeypatch.setattr(config_mod, "DIRECTORY_IN_CHAIN_BUDGET_SECONDS", 25.0)
    _in_chain_fake(ad, monkeypatch, cost=10.0)                      # reads start at 0, 10, 20; the 4th at 30
    dns = _ou_groups(ad, 6)
    with caplog.at_level(logging.WARNING, logger=ldap_browse.__name__):
        result = await _sync()
    await _index_from_store()
    k = 3
    assert result.groups_in_chain_skipped == len(dns) - k
    assert (await dsvc.status_extras("global"))["groups_in_chain_skipped"] == len(dns) - k
    assert len(_ou_in_chain_reads(ad)) == k
    mirrors = {g.dn: g for g in await dir_store.list_groups("global", members=True, unbounded=True)}
    for i, dn in enumerate(sorted(dns, key=str.casefold)):
        read = i < k
        assert (mirrors[dn].in_chain_user_guids is not None, mirrors[dn].in_chain_skipped) == (read, not read), dn
        look = mi.lookup_group("global", mirrors[dn].sid)
        assert look.nested_groups_covered is (True if read else False), dn
        assert ("u-frank" in look.members) is read, dn
    assert "3 of 6 groups use the member walk" in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["budget", "timeout", "refused_page"])
async def test_r4_ic_a_read_cut_part_way_uses_the_walk_never_a_partial_set(ad, monkeypatch, how) -> None:
    monkeypatch.setattr(config_mod, "DIRECTORY_IN_CHAIN_ALL_GROUPS", True)
    monkeypatch.setattr(config_mod, "DIRECTORY_IN_CHAIN_BUDGET_SECONDS", 25.0)
    # One person per page: the chain of Staff-All (alice, frank) takes two pages.
    _in_chain_fake(ad, monkeypatch, cost=30.0 if how == "budget" else 0.0, page_size=1)  # page 2 after 25 s
    if how == "timeout":
        ad["dir"].raise_on[OU_IN_CHAIN] = (TimeoutError("timed out"), 2)
    elif how == "refused_page":
        ad["dir"].refuse[OU_IN_CHAIN] = ("timeLimitExceeded", 2)
    _add_group(ad, STAFF_ALL, [ALICE, CONTRACTORS], n=9)
    result = await _sync()
    await _index_from_store()
    assert result.groups_in_chain_skipped == 1
    mirror = await _mirror(STAFF_ALL)
    assert mirror.in_chain_user_guids is None and mirror.in_chain_skipped is True
    look = mi.lookup_group("global", STAFF_ALL_SID)
    assert look.nested_groups_covered is False and look.members == ("u-alice",)      # the walk: alice only
    assert "nested_groups_not_covered" in look.partial_reason


@pytest.mark.asyncio
async def test_r4_ic_picked_groups_are_not_under_the_budget_and_keep_f1(ad, monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "DIRECTORY_IN_CHAIN_ALL_GROUPS", True)
    monkeypatch.setattr(config_mod, "DIRECTORY_IN_CHAIN_BUDGET_SECONDS", 1.0)
    _in_chain_fake(ad, monkeypatch, cost=5.0)
    _ou_groups(ad, 2)
    result = await _sync()
    await _index_from_store()
    assert len(_ou_in_chain_reads(ad)) == 1 and result.groups_in_chain_skipped == 1
    vpn = mi.lookup_group("global", VPN_SID)
    assert vpn.nested_groups_covered is True and "u-frank" in vpn.members          # the pick's chain, as before
    ad["dir"].refuse["picked_group_members"] = ("busy", 1)                          # F1: a refused pick fails it
    with pytest.raises(HTTPException) as err:
        await _sync()
    assert err.value.status_code == 502 and err.value.detail["code"] == "directory_read_incomplete"
