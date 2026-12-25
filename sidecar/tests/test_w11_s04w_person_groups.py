"""W11 M6 part B: the person-groups adapter over s3's member index (lead: option 1; RULINGS (CTO) W11 M6).

- s3's ``GroupLookup`` carries the group's ``object_guid`` (from the index row; nothing else in s3 changes);
- ``person_groups.member_index_reader`` maps the person's ``groups`` / ``allow_groups`` (s3 group ids: a SID for an
  AD group) through ``lookup_group`` to objectGUIDs, by objectGUID only. ``no_index`` and ``not_in_directory`` are
  unreadable; ``disabled`` and stale are readable with no ``allow_groups``; the read is bounded by
  ``READ_TIMEOUT_SECONDS``;
- a group with no objectGUID backs no allow and is named in ``unmapped_groups``; the person is then unreadable for
  blocks (``blocks_readable``), CTO: a group block is never silently skipped;
- the app start installs the adapter (``set_reader``); D1 runs with it;
- at save, a group rule naming a group the index cannot map to an objectGUID is refused, never stored.
"""

from __future__ import annotations

import asyncio
import re
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import database as database_mod
from sidecar.app.identity import member_index as mi
from sidecar.app.identity import more_than_group
from sidecar.app.identity import person_groups as pg
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.identity_directory_env import group, load_directory, no_directory, person, stale
from sidecar.tests.identity_rules_d1_env import GROUP_B, env  # noqa: F401 - env is a fixture
from sidecar.tests.identity_rules_env import BASE, GROUP, PERSON, api, body, host, stored_row  # noqa: F401

APP = Path(__file__).resolve().parents[1] / "app"
SID_FIN = "S-1-5-21-1-2-3-1104"
SID_NOGUID = "S-1-5-21-1-2-3-1105"
PERSON_B = "3f2504e0-4f89-11d3-9a0c-0305e82c33b2"


@pytest.fixture
def wired(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pg, "_reader", pg._reader)
    pg.set_reader(pg.member_index_reader)


def read(guid: str = PERSON) -> pg.PersonGroups:
    return asyncio.run(pg.read("global", guid))


# --- s3: GroupLookup.object_guid ------------------------------------------------------------------------------


def test_group_lookup_carries_the_groups_object_guid(monkeypatch: pytest.MonkeyPatch) -> None:
    load_directory(monkeypatch, [group(GROUP, "Finance", sid=SID_FIN, members=[PERSON]),
                                 group("", "NoGuid", sid=SID_NOGUID, members=[PERSON])], [person(PERSON, "ana")])
    by_sid = mi.lookup_group("global", SID_FIN)
    assert (by_sid.found, by_sid.group_id, by_sid.object_guid) == (True, SID_FIN, GROUP)
    assert mi.lookup_group("global", GROUP).object_guid == GROUP  # the alias map takes the GUID too
    no_guid = mi.lookup_group("global", SID_NOGUID)
    assert (no_guid.found, no_guid.object_guid) == (True, "")


def test_a_deleted_group_keeps_its_object_guid_and_no_index_has_none(monkeypatch: pytest.MonkeyPatch) -> None:
    load_directory(monkeypatch, [group(GROUP, "Finance", sid=SID_FIN, deleted="2026-12-01T00:00:00Z")])
    gone = mi.lookup_group("global", SID_FIN)
    assert (gone.found, gone.missing_in_directory, gone.object_guid) == (False, True, GROUP)
    no_directory(monkeypatch)
    assert mi.lookup_group("global", SID_FIN).object_guid == ""


# --- the adapter: each PersonLookup reason ------------------------------------------------------------------


def test_no_index_is_unreadable(wired, monkeypatch: pytest.MonkeyPatch) -> None:
    no_directory(monkeypatch)
    out = read()
    assert (out.readable, out.reason, out.groups, out.allow_groups, out.blocks_readable) == (
        False, "no_index", (), frozenset(), False
    )


def test_not_in_directory_is_unreadable(wired, monkeypatch: pytest.MonkeyPatch) -> None:
    load_directory(monkeypatch, [group(GROUP, "Finance", members=[PERSON_B])], [person(PERSON_B, "bob")])
    out = read()
    assert (out.readable, out.reason, out.blocks_readable) == (False, "not_in_directory", False)


def test_ok_maps_every_group_to_its_object_guid(wired, monkeypatch: pytest.MonkeyPatch) -> None:
    load_directory(monkeypatch, [group(GROUP, "Finance", sid=SID_FIN, members=[PERSON]),
                                 group(GROUP_B, "Sales", members=[PERSON])], [person(PERSON, "ana")])
    out = read()
    assert out.readable and out.reason == "ok" and out.blocks_readable
    assert sorted(out.groups) == [(GROUP, "Finance"), (GROUP_B, "Sales")]
    assert out.allow_groups == frozenset({GROUP, GROUP_B})
    assert out.unmapped_groups == () and out.person_name is None


def test_a_disabled_account_is_readable_with_its_groups_and_no_allow_groups(wired, monkeypatch) -> None:
    load_directory(monkeypatch, [group(GROUP, "Finance", members=[PERSON])], [person(PERSON, "ana", disabled=True)])
    out = read()
    assert out.readable and out.blocks_readable
    assert out.groups == ((GROUP, "Finance"),) and out.allow_groups == frozenset()


def test_a_stale_directory_is_readable_with_no_allow_groups(wired, monkeypatch: pytest.MonkeyPatch) -> None:
    load_directory(monkeypatch, [group(GROUP, "Finance", members=[PERSON], read_at=stale())], [person(PERSON, "ana")],
                   synced_at=stale())
    out = read()
    assert out.readable and out.groups == ((GROUP, "Finance"),) and out.allow_groups == frozenset()


@pytest.mark.parametrize("which", ["truncated", "stale_group"])
def test_a_truncated_or_stale_group_is_left_out_of_allow_groups(wired, monkeypatch, which: str) -> None:
    odd = group(GROUP_B, "Sales", members=[PERSON], truncated=which == "truncated",
                read_at=stale() if which == "stale_group" else None)
    load_directory(monkeypatch, [group(GROUP, "Finance", members=[PERSON]), odd], [person(PERSON, "ana")])
    out = read()
    assert out.readable and sorted(out.groups) == [(GROUP, "Finance"), (GROUP_B, "Sales")]
    assert out.allow_groups == frozenset({GROUP})


# --- by objectGUID only ------------------------------------------------------------------------------------


def test_groups_are_matched_by_object_guid_never_by_sid_or_name(wired, monkeypatch: pytest.MonkeyPatch) -> None:
    other = "6b29fc40-ca47-1067-b31d-00dd010662db"
    load_directory(monkeypatch, [group(GROUP, "Finance", sid=SID_FIN, members=[PERSON]),
                                 group(other, "Finance", members=[PERSON_B])],
                   [person(PERSON, "ana"), person(PERSON_B, "bob")])
    out = read()
    assert out.groups == ((GROUP, "Finance"),) and out.allow_groups == frozenset({GROUP})
    assert SID_FIN not in repr(out)  # the SID never leaves the adapter
    assert read(PERSON_B).allow_groups == frozenset({other})  # same name, another group


def test_an_upper_case_object_guid_is_read_in_the_rules_form(wired, monkeypatch: pytest.MonkeyPatch) -> None:
    load_directory(monkeypatch, [group(GROUP.upper(), "Finance", members=[PERSON])], [person(PERSON, "ana")])
    assert read().allow_groups == frozenset({GROUP})


# --- a group with no objectGUID (CTO: never a silent skip) -----------------------------------------------------


def test_a_group_with_no_object_guid_backs_no_allow_and_makes_blocks_unreadable(wired, monkeypatch) -> None:
    load_directory(monkeypatch, [group(GROUP, "Finance", members=[PERSON]),
                                 group("", "Contractors", sid=SID_NOGUID, members=[PERSON])], [person(PERSON, "ana")])
    out = read()
    assert out.readable  # allows read GUID-only: a group without one cannot be a rule subject
    assert out.groups == ((GROUP, "Finance"),) and out.allow_groups == frozenset({GROUP})
    assert out.unmapped_groups == ("Contractors",)  # kept under its name, for the labels
    assert out.blocks_readable is False  # a block on a group we cannot map must not pass unchecked


def test_blocks_are_unreadable_whenever_the_groups_are() -> None:
    assert pg.PersonGroups(readable=False, reason="timeout").blocks_readable is False
    assert pg.PersonGroups(readable=True, reason="ok").blocks_readable is True
    assert pg.PersonGroups(readable=True, reason="ok", unmapped_groups=("x",)).blocks_readable is False


# --- the bound --------------------------------------------------------------------------------------------


def test_the_read_is_bounded_by_read_timeout_seconds(wired, monkeypatch: pytest.MonkeyPatch) -> None:
    guids = [f"6b29fc40-ca47-1067-b31d-{i:012x}" for i in range(1, 41)]
    load_directory(monkeypatch, [group(g, f"G{i}", members=[PERSON]) for i, g in enumerate(guids)],
                   [person(PERSON, "ana")])
    real = mi.lookup_group

    def slow(*a, **k):
        time.sleep(0.01)
        return real(*a, **k)

    monkeypatch.setattr(mi, "lookup_group", slow)
    monkeypatch.setattr(pg, "READ_TIMEOUT_SECONDS", 0.05)
    out = read()
    assert (out.readable, out.reason) == (False, "timeout")


def test_an_index_swapped_during_the_read_is_unreadable(wired, monkeypatch: pytest.MonkeyPatch) -> None:
    groups = [group(GROUP, "Finance", members=[PERSON]), group(GROUP_B, "Sales", members=[PERSON])]
    people = [person(PERSON, "ana")]
    load_directory(monkeypatch, groups, people, generation=1)
    real = mi.lookup_group
    calls = []

    def swap_after_first(*a, **k):
        out = real(*a, **k)
        if not calls:
            load_directory(monkeypatch, groups, people, generation=2)
        calls.append(1)
        return out

    monkeypatch.setattr(mi, "lookup_group", swap_after_first)
    out = read()
    assert (out.readable, out.reason) == (False, "index_changed")


# --- the app start installs it --------------------------------------------------------------------------


def test_the_app_start_installs_the_adapter_and_shutdown_takes_it_out(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import main as app_main
    from sidecar.tests.test_logs_api import _patch_lifespan_deps

    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    assert pg._reader is pg._unwired
    with TestClient(app_main.app, raise_server_exceptions=False):
        assert pg._reader is pg.member_index_reader
    assert pg._reader is pg._unwired


# --- D1 with the reader wired -------------------------------------------------------------------------------


def _group_allow(i: int, subject: str) -> dict:
    return stored_row(2000 + i, scope="group", subject=subject, target=host("example.com"), verdict="allow")


def test_d1_with_the_reader_wired_a_group_allow_covers_the_person(env, monkeypatch: pytest.MonkeyPatch) -> None:
    assert pg._reader is pg.member_index_reader  # the app start installed it
    load_directory(monkeypatch, [group(GROUP, "Finance", members=[PERSON])], [person(PERSON, "ana")])
    env.mongo.rules.docs[_group_allow(1, GROUP)["_id"]] = _group_allow(1, GROUP)
    r = env.create()
    assert r.status_code == 201, r.text
    assert env.item(r.json()["rule"]["id"]) is None


def test_d1_with_the_reader_wired_a_same_named_other_group_does_not_cover(env, monkeypatch) -> None:
    other = "6b29fc40-ca47-1067-b31d-00dd010662db"
    load_directory(monkeypatch, [group(GROUP, "Finance", members=[PERSON]), group(other, "Finance")],
                   [person(PERSON, "ana")])
    env.mongo.rules.docs[_group_allow(1, other)["_id"]] = _group_allow(1, other)
    rid = env.create().json()["rule"]["id"]
    labels = env.item(rid)["labels"]
    assert (labels["group_ref"], labels["group"], labels["groups_unreadable"]) == (GROUP, "Finance", False)


def test_d1_with_the_reader_wired_a_truncated_group_does_not_cover(env, monkeypatch: pytest.MonkeyPatch) -> None:
    load_directory(monkeypatch, [group(GROUP, "Finance", members=[PERSON], truncated=True)], [person(PERSON, "ana")])
    env.mongo.rules.docs[_group_allow(1, GROUP)["_id"]] = _group_allow(1, GROUP)
    rid = env.create().json()["rule"]["id"]
    assert env.item(rid) is not None and env.item(rid)["labels"]["groups_unreadable"] is False


def test_d1_with_the_reader_wired_a_person_not_in_the_directory_raises_it_unreadable(env, monkeypatch) -> None:
    load_directory(monkeypatch, [group(GROUP, "Finance", members=[PERSON_B])], [person(PERSON_B, "bob")])
    env.mongo.rules.docs[_group_allow(1, GROUP)["_id"]] = _group_allow(1, GROUP)
    rid = env.create().json()["rule"]["id"]
    assert env.item(rid)["labels"]["groups_unreadable"] is True
    assert env.exc(rid)["groups_reason"] == "not_in_directory"


# --- blocks fail closed: what reads the groups today -------------------------------------------------------


def test_d1_never_decides_a_block_and_no_decision_path_reads_the_groups() -> None:
    """D1 looks at person allow and rbi only; no verdict reads the person's groups before slice 6, which must treat
    ``not blocks_readable`` as "cannot check" (fail closed)."""
    assert not more_than_group.applies("person", "block") and not more_than_group.applies("group", "block")
    pattern = re.compile(r"person_groups\.(read|set_reader|member_index_reader)\b|from \.person_groups import"
                         r"|from \. import person_groups|identity import person_groups")
    users = sorted(str(p.relative_to(APP)) for p in APP.rglob("*.py")
                   if pattern.search(p.read_text(encoding="utf-8", errors="replace")))
    assert users == ["identity/more_than_group.py", "main.py"], users


# --- at save: a group the index cannot map is refused --------------------------------------------------------


def _create(api, **kw):
    return api.client.post(BASE, json=body(**kw))


def _refused_and_nothing_written(api, r, status: int, code: str) -> dict:
    assert r.status_code == status, r.text
    detail = r.json()["detail"]
    assert detail["code"] == code
    assert api.mongo.rules.docs == {} and api.mongo.rev() == 0
    assert api.trail.rows == []
    return detail


def test_a_group_rule_on_a_group_the_index_does_not_hold_is_refused(api, monkeypatch) -> None:
    load_directory(monkeypatch, [group(GROUP, "Finance")])
    detail = _refused_and_nothing_written(api, _create(api, scope="group", subject=GROUP_B), 422,
                                          "group_not_in_directory")
    assert detail["reason"] == "unknown"


def test_a_group_rule_on_a_deleted_group_is_refused(api, monkeypatch: pytest.MonkeyPatch) -> None:
    load_directory(monkeypatch, [group(GROUP, "Finance", deleted="2026-12-01T00:00:00Z")])
    detail = _refused_and_nothing_written(api, _create(api, scope="group", subject=GROUP), 422,
                                          "group_not_in_directory")
    assert detail["reason"] == "deleted"


def test_a_group_rule_with_no_index_loaded_cannot_be_checked_and_is_refused(api, monkeypatch) -> None:
    no_directory(monkeypatch)
    _refused_and_nothing_written(api, _create(api, scope="group", subject=GROUP), 503, "directory_unavailable")


def test_a_group_rule_on_a_mapped_group_is_stored(api, monkeypatch: pytest.MonkeyPatch) -> None:
    load_directory(monkeypatch, [group(GROUP, "Finance", sid=SID_FIN)])
    r = _create(api, scope="group", subject=GROUP)
    assert r.status_code == 201, r.text


def test_a_person_rule_names_no_group_and_needs_no_index(api, monkeypatch: pytest.MonkeyPatch) -> None:
    no_directory(monkeypatch)
    assert _create(api).status_code == 201


def test_updating_a_group_rule_whose_group_left_the_index_is_refused(api, monkeypatch) -> None:
    load_directory(monkeypatch, [group(GROUP, "Finance")])
    rule = _create(api, scope="group", subject=GROUP).json()["rule"]
    load_directory(monkeypatch, [group(GROUP_B, "Sales")], generation=2)
    r = api.client.patch(f"{BASE}/{rule['id']}", json={"rev": rule["rev"], "verdict": "monitor"})
    assert r.status_code == 422, r.text
    assert r.json()["detail"]["code"] == "group_not_in_directory"
    assert api.mongo.rules.docs[rule["id"]]["verdict"] == "block" and api.mongo.rev() == 1
