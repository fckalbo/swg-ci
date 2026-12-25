"""W11 slice 3, round 5 (RULING (CTO) W11 S3 ROUND 4).

Item 1, W11-S3-V2-UPGRADE-GAP. After the update the pointer names a v1 document. The leader skipped the
rebuild (the pointer's ``directory_synced_at`` equalled the wanted one) and every restarted worker refuses
v1, so no index loaded until the next directory sync. Now:

* the pointer carries ``index_version``; the leader rebuilds, with no sync, when it is missing or not 2,
  or when the document it names does not read as v2 (missing, v1, cut, bad counts);
* a rebuild that keeps failing runs once per ``_BUILD_RETRY_SECONDS``;
* never silent: when the rebuild cannot read its inputs, or no readable v2 index exists for a tenant
  with an import, ``status()`` gives ``not_loaded_reason`` (``NOT_LOADED_REASONS``) and the leader opens
  ``identity.group_index_not_loaded`` (``reason``). CTO condition: the next successful publish closes it
  (``active: false``), as ``identity.groups_kept_previous`` closes on a good read.

Item 2 (CTO (B)): Mongo is the only source of group member lists.

* ``replace_groups``: Mongo gets the full rows; the Redis copy and memory get rows without
  ``member_dns`` / ``member_user_guids`` / ``in_chain_user_guids`` (counts kept). No Mongo or a failed
  write raises ``GroupsNotSaved`` before the copies change; the sync fails (503
  ``directory_groups_not_saved``, ``identity.sync_failed``) and asks for no index.
* ``list_groups(members=...)`` has no default. With members: Mongo only, ``GroupMembersUnreadable`` when
  it is absent or fails, never a fallback, never an empty list instead. Rows only: Mongo, then the
  copies, each Mongo error and fallback logged and counted (``swg_directory_store_errors_total``).
* The three member readers handle the error like their truncated path: the index build publishes nothing
  (``members_unreadable``), ``access/resolve`` grants nobody, the AI pack's group logins raise and its
  group exceptions drop as ``directory_unreadable``.
"""

from __future__ import annotations

import copy
import inspect
import json
import logging
import re
import time
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi import HTTPException
from prometheus_client import REGISTRY

from sidecar.app import database as database_mod
from sidecar.app.directory_sync import service as dsvc
from sidecar.app.directory_sync import store as dir_store
from sidecar.app.directory_sync.models import InventorySnapshot
from sidecar.app.identity import member_index as mi
from sidecar.app.notifications import preferences
from sidecar.tests.fake_directory_groups import FakeGroupsCollection
from sidecar.tests.test_w8_s3_member_index import NOW, STAFF, _iso
from sidecar.tests.test_w8_s3_member_index import USERS as MI_USERS
from sidecar.tests.test_w8_s3_member_index import _as_new_worker as mi_new_worker
from sidecar.tests.test_w8_s3_member_index import _group as mi_group
from sidecar.tests.test_w8_s3_member_index import _publish as mi_publish
from sidecar.tests.test_w8_s3_member_index import box  # noqa: F401  (the fixture)
from sidecar.tests.test_w8_s3_round2 import CONTRACTORS, VPN
from sidecar.tests.test_w8_s3_round2 import _sync as r2_sync
from sidecar.tests.test_w8_s3_round2 import ad  # noqa: F401  (the fixture)
from sidecar.tests.test_w8_s3_sync_dry_run import _RecordingCollection as R2Collection

INDEX = "swg:identity:member_index:global:{}"
CURRENT = "swg:identity:member_index:global:current"
NOT_LOADED = "swg:identity:member_index:global:not_loaded"
WANT = "swg:identity:member_index:want"
FINANCE_SID = "S-1-5-21-7-Finance"
SYNCED = _iso(NOW - timedelta(hours=1))
SNAPSHOT_KEY = "swg:directory_sync:snapshot:global"


def _not_loaded_events(box) -> list[dict]:  # noqa: ANN001
    return [f for e, f in box["notified"] if e == "identity.group_index_not_loaded"]


async def _save_import() -> None:
    finance = mi_group("Finance", users=["u1"])
    finance.synced_at = SYNCED
    await dir_store.save_snapshot("global", InventorySnapshot(users=list(MI_USERS), synced_at=SYNCED,
                                                             selected_ou_dns=[STAFF]))
    await dir_store.replace_groups("global", [finance], synced_at=SYNCED)


async def _after_the_update(box, *, gen: int = 5) -> None:  # noqa: ANN001
    """What the update leaves: the saved import, a v1 document under a pointer with no ``index_version``,
    and a want equal to the pointer's ``directory_synced_at`` (so the round-4 leader built nothing)."""
    await _save_import()
    v1 = {"version": 1, "tenant": "global", "generation": gen, "built_at": "t", "directory_synced_at": SYNCED,
          "groups": {FINANCE_SID: {"name": "Finance", "truncated": False}}, "user_groups": {"u1": [FINANCE_SID]}}
    box["redis"].kv[INDEX.format(gen)] = json.dumps(v1)
    box["redis"].kv[CURRENT] = json.dumps({"tenant": "global", "generation": gen, "built_at": "t",
                                           "directory_synced_at": SYNCED})
    box["redis"].kv["swg:identity:member_index:global:seq"] = str(gen)
    box["redis"].hashes[WANT] = {"global": SYNCED}


# --- the pointer carries index_version; the leader rebuilds what does not read as v2 -------------------------


@pytest.mark.asyncio
async def test_r5_1_the_pointer_carries_index_version_2(box) -> None:
    await mi_publish(MI_USERS, [mi_group("Finance", users=["u1"])])
    assert json.loads(box["redis"].kv[CURRENT])["index_version"] == mi.INDEX_VERSION == 2


@pytest.mark.asyncio
async def test_r5_1_a_v1_pointer_is_rebuilt_on_the_first_tick_with_no_sync_and_a_fresh_worker_serves_it(box) -> None:
    await _after_the_update(box)
    mi_new_worker()                                                     # a restarted worker refuses v1
    assert await mi.refresh("global") is False and mi.lookup_person("global", "u1").reason == "no_index"
    assert await mi.leader_tick() == [("global", 6)]
    assert box["redis"].hashes[WANT] == {"global": SYNCED}             # no sync, no want change
    pointer = json.loads(box["redis"].kv[CURRENT])
    assert (pointer["generation"], pointer["index_version"], pointer["directory_synced_at"]) == (6, 2, SYNCED)
    mi_new_worker()
    assert await mi.refresh("global") is True and mi.current_generation("global") == 6
    person = mi.lookup_person("global", "u1")                           # the group-block path
    assert person.groups == (FINANCE_SID,) and person.reason == "ok"
    assert mi.status("global")["loaded"] is True and mi.status("global")["not_loaded_reason"] is None
    assert await mi.leader_tick() == []                                 # then left alone


@pytest.mark.asyncio
@pytest.mark.parametrize("damage", ["missing", "cut", "counts", "v1"])
async def test_r5_1_a_v2_pointer_whose_document_does_not_read_as_v2_is_rebuilt_on_the_first_tick(box, damage) -> None:
    gen = await mi_publish(MI_USERS, [mi_group("Finance", users=["u1"])])
    key = INDEX.format(gen)
    head, packed = box["redis"].kv[key].split("\n", 1)
    header = json.loads(head)
    if damage == "missing":
        del box["redis"].kv[key]
    elif damage == "cut":
        box["redis"].kv[key] = head + "\n" + packed[: len(packed) // 2]
    elif damage == "counts":
        box["redis"].kv[key] = json.dumps({**header, "memberships": header["memberships"] + 1}) + "\n" + packed
    else:
        box["redis"].kv[key] = json.dumps({"version": 1, "tenant": "global", "generation": gen, "groups": {}})
    pointer = json.loads(box["redis"].kv[CURRENT])
    pointer["index_version"] = 2                                        # a v2 pointer
    box["redis"].kv[CURRENT] = json.dumps(pointer)
    mi.reset_for_tests()                                                # the leader after a restart
    assert await mi.leader_tick() == [("global", gen + 1)]
    mi_new_worker()
    assert await mi.refresh("global") is True and mi.current_generation("global") == gen + 1
    assert mi.lookup_person("global", "u1").groups == (FINANCE_SID,)


@pytest.mark.asyncio
async def test_r5_1_a_document_gone_after_the_leader_read_it_is_rebuilt(box) -> None:
    gen = await mi_publish(MI_USERS, [mi_group("Finance", users=["u1"])])
    assert await mi.leader_tick() == []
    del box["redis"].kv[INDEX.format(gen)]
    assert await mi.leader_tick() == [("global", gen + 1)]


@pytest.mark.asyncio
async def test_r5_1_a_round_4_pointer_is_rebuilt_once_then_left_alone(box) -> None:
    gen = await mi_publish(MI_USERS, [mi_group("Finance", users=["u1"])])
    pointer = json.loads(box["redis"].kv[CURRENT])
    pointer.pop("index_version", None)                                  # a round-4 pointer, a readable v2 document
    box["redis"].kv[CURRENT] = json.dumps(pointer)
    mi.reset_for_tests()
    assert await mi.leader_tick() == [("global", gen + 1)]
    assert json.loads(box["redis"].kv[CURRENT])["index_version"] == 2
    assert await mi.leader_tick() == [] and await mi.leader_tick() == []
    assert all(e["active"] is False for e in _not_loaded_events(box))


@pytest.mark.asyncio
async def test_r5_1_a_checked_generation_is_not_decoded_again_on_each_tick(box) -> None:
    gen = await mi_publish(MI_USERS, [mi_group("Finance", users=["u1"])])
    box["redis"].gets.clear()
    for _ in range(3):
        assert await mi.leader_tick() == []
    assert INDEX.format(gen) not in box["redis"].gets


# --- never silent ------------------------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("how, reason", [
    ("snapshot_gone", "snapshot_unreadable"),
    ("snapshot_raises", "snapshot_unreadable"),
    ("held", "document_unreadable"),
])
async def test_r5_1_a_rebuild_that_cannot_read_its_inputs_says_so_until_a_publish(
        box, monkeypatch, caplog, how, reason) -> None:
    await _after_the_update(box)
    load_snapshot = dir_store.load_snapshot
    if how == "snapshot_gone":
        dir_store._memory_snapshot.clear()  # noqa: SLF001
        snapshot_copy = box["redis"].kv.pop(SNAPSHOT_KEY)
    elif how == "snapshot_raises":
        async def _down(_tenant):  # noqa: ANN001
            raise RuntimeError("database not answering")

        monkeypatch.setattr(dir_store, "load_snapshot", _down)
    else:
        box["held"]["value"] = True
    with caplog.at_level(logging.ERROR, logger=mi.__name__):
        assert await mi.leader_tick() == []
    assert json.loads(box["redis"].kv[CURRENT])["generation"] == 5      # nothing published
    assert f"not loaded ({reason})" in caplog.text
    status = mi.status("global")
    assert status["loaded"] is False and status["not_loaded_reason"] == reason
    assert _not_loaded_events(box) == [{"active": True, "reason": reason}]
    # Another worker: from the shared state on its poll, and from the event.
    mi_new_worker()
    assert mi.status("global")["not_loaded_reason"] is None
    await mi.poll_once()
    assert mi.status("global")["not_loaded_reason"] == reason
    mi_new_worker()
    message = next(json.loads(m) for _c, m in reversed(box["redis"].published) if "not_loaded_reason" in json.loads(m))
    assert message == {"tenant": "global", "not_loaded_reason": reason}
    await mi.handle_event(json.dumps(message))
    assert mi.status("global")["not_loaded_reason"] == reason
    # The inputs come back: the next tick publishes, and the item closes.
    if how == "snapshot_gone":
        box["redis"].kv[SNAPSHOT_KEY] = snapshot_copy
    monkeypatch.setattr(dir_store, "load_snapshot", load_snapshot)
    box["held"]["value"] = False
    assert await mi.leader_tick() == [("global", 6)]
    assert _not_loaded_events(box)[-1] == {"active": False}
    assert mi.status("global")["not_loaded_reason"] is None and NOT_LOADED not in box["redis"].kv
    mi_new_worker()
    await mi.poll_once()
    status = mi.status("global")
    assert status["loaded"] is True and status["not_loaded_reason"] is None


@pytest.mark.asyncio
async def test_r5_1_an_import_whose_snapshot_cannot_be_read_and_no_index_yet_says_so(box) -> None:
    box["redis"].hashes[WANT] = {"global": SYNCED}                     # a sync asked; its snapshot is gone
    assert await mi.leader_tick() == []
    assert mi.status("global")["not_loaded_reason"] == "snapshot_unreadable"
    assert _not_loaded_events(box) == [{"active": True, "reason": "snapshot_unreadable"}]


@pytest.mark.asyncio
async def test_r5_1_a_box_with_nothing_imported_is_not_reported(box) -> None:
    assert await mi.leader_tick() == []
    assert mi.status("global")["not_loaded_reason"] is None and _not_loaded_events(box) == []


@pytest.mark.asyncio
async def test_r5_1_a_failing_rebuild_runs_once_per_retry_interval(box, monkeypatch) -> None:
    await _after_the_update(box)
    calls: list[str] = []

    async def _down(tenant):  # noqa: ANN001
        calls.append(tenant)
        raise RuntimeError("database not answering")

    monkeypatch.setattr(dir_store, "load_snapshot", _down)
    for _ in range(3):
        assert await mi.leader_tick() == []
    assert calls == ["global"]                                          # throttled
    assert _not_loaded_events(box) == [{"active": True, "reason": "snapshot_unreadable"}]
    monkeypatch.setattr(mi, "_BUILD_RETRY_SECONDS", 0)                  # the interval has passed
    assert await mi.leader_tick() == []
    assert calls == ["global", "global"]
    assert len(_not_loaded_events(box)) == 1                            # still open, not sent again


@pytest.mark.asyncio
async def test_r5_1_cto_the_item_closes_on_the_next_successful_publish(box) -> None:
    await mi.report_not_loaded("global", "members_unreadable")
    assert _not_loaded_events(box) == [{"active": True, "reason": "members_unreadable"}]
    assert mi.status("global")["not_loaded_reason"] == "members_unreadable"
    assert await mi_publish(MI_USERS, [mi_group("Finance", users=["u1"])]) == 1
    assert _not_loaded_events(box)[-1] == {"active": False}
    assert mi.status("global")["not_loaded_reason"] is None
    # Every publish says it (as identity.groups_kept_previous on every good group read).
    assert await mi_publish(MI_USERS, [mi_group("Finance", users=["u1"])]) == 2
    assert _not_loaded_events(box)[-2:] == [{"active": False}, {"active": False}]


def test_r5_1_status_has_not_loaded_reason_with_or_without_an_index() -> None:
    mi.reset_for_tests()
    assert mi.status("global")["not_loaded_reason"] is None


def test_r5_1_not_loaded_reasons_is_one_closed_literal_line() -> None:
    assert mi.NOT_LOADED_REASONS == ("members_unreadable", "snapshot_unreadable", "document_unreadable")
    source = Path(mi.__file__).read_text(encoding="utf-8")
    assert re.search(r'^NOT_LOADED_REASONS = \("members_unreadable", "snapshot_unreadable", "document_unreadable"\)$',
                     source, re.M)
    reported = set(re.findall(r'report_not_loaded\(tid, "([a-z_]+)"\)', source))
    assert reported and reported <= set(mi.NOT_LOADED_REASONS)


@pytest.mark.asyncio
async def test_r5_1_a_reason_outside_the_set_is_refused(box) -> None:
    with pytest.raises(ValueError):
        await mi.report_not_loaded("global", "redis_down")
    assert _not_loaded_events(box) == [] and mi.status("global")["not_loaded_reason"] is None


def test_r5_1_the_not_loaded_item_is_in_the_catalog_the_inbox_and_the_identity_category() -> None:
    from sidecar.app.notifications.catalog import EVENT_CATALOG
    from sidecar.app.notifications.inbox import GUIDANCE
    from sidecar.app.notifications.types import Domain, Severity

    entry = EVENT_CATALOG["identity.group_index_not_loaded"]
    assert (entry.domain, entry.default_severity) == (Domain.IDENTITY, Severity.WARNING)
    assert "members_unreadable" in entry.summary_template.format(reason="members_unreadable")
    assert "identity.group_index_not_loaded" in GUIDANCE
    assert preferences.category_for("identity.group_index_not_loaded", "warning") == "identity"


# --- item 2 (CTO (B)): Mongo is the only source of member lists ---------------------------------------------

GROUPS_COPY = "swg:directory_sync:groups:global"
HR_SID = "S-1-5-21-7-HR"
OLD = _iso(NOW - timedelta(hours=30))                                    # past the 24 h stale limit
NEW = _iso(NOW - timedelta(minutes=5))
UNREADABLE = "directory members unreadable: fail-closed (no one granted until the member lists can be read)"
NOT_SAVED = {"code": "directory_groups_not_saved",
             "message": "Could not save the directory groups. Group rules were not rebuilt from this sync; run it again."}


def _store_errors(op: str, kind: str) -> float:
    return REGISTRY.get_sample_value("swg_directory_store_errors_total", {"op": op, "kind": kind}) or 0.0


def _groups(at: str, **users) -> list:  # noqa: ANN003
    out = []
    for cn, members in users.items():
        g = mi_group(cn, users=members)
        g.synced_at = at
        out.append(g)
    return out


async def _import(at: str = SYNCED, **users) -> None:  # noqa: ANN003
    await dir_store.save_snapshot("global", InventorySnapshot(users=list(MI_USERS), synced_at=at, selected_ou_dns=[STAFF]))
    await dir_store.replace_groups("global", _groups(at, **(users or {"Finance": ["u1"]})), synced_at=at)


def _break_mongo(box, monkeypatch, how: str) -> None:  # noqa: ANN001
    if how == "absent":
        monkeypatch.setattr(database_mod, "authenticated_collection", lambda _name: None)
    else:
        box["groups"].fail_find = RuntimeError("database not answering")


def _mend_mongo(box, monkeypatch) -> None:  # noqa: ANN001
    groups = box["groups"]
    groups.fail_find = None
    monkeypatch.setattr(database_mod, "authenticated_collection",
                        lambda name: groups if name == dir_store.GROUPS_COLLECTION else None)


BROKEN = pytest.mark.parametrize("how", ["absent", "failing"])


@pytest.mark.asyncio
async def test_r5_2_mongo_gets_the_member_lists_and_the_copies_get_rows_without_them(box) -> None:
    (finance,) = _groups(SYNCED, Finance=["u1"])
    finance.in_chain_user_guids = ["u1"]
    finance.members_unresolved, finance.nested_groups_not_imported = 2, 1
    await dir_store.replace_groups("global", [finance], synced_at=SYNCED)
    (doc,) = box["groups"].rows()
    assert (doc["member_user_guids"], doc["member_dns"], doc["in_chain_user_guids"]) == (["u1"], [], ["u1"])
    for row in (json.loads(box["redis"].kv[GROUPS_COPY])[0], dir_store._memory_groups["global"][0]):  # noqa: SLF001
        assert not set(dir_store.MEMBER_FIELDS) & set(row)
        assert (row["sid"], row["member_count"], row["members_unresolved"], row["nested_groups_not_imported"],
                row["synced_at"]) == (FINANCE_SID, finance.member_count, 2, 1, SYNCED)


def test_r5_2_list_groups_has_no_default_members_mode() -> None:
    members = inspect.signature(dir_store.list_groups).parameters["members"]
    assert members.kind is inspect.Parameter.KEYWORD_ONLY and members.default is inspect.Parameter.empty


@pytest.mark.asyncio
@BROKEN
async def test_r5_2_with_members_it_reads_mongo_only_and_raises_a_named_error(box, monkeypatch, caplog, how) -> None:
    await _import()
    kind = "mongo_absent" if how == "absent" else "mongo_error"
    before = _store_errors("list_groups", kind)
    _break_mongo(box, monkeypatch, how)
    box["redis"].gets.clear()
    with caplog.at_level(logging.WARNING, logger=dir_store.__name__), pytest.raises(dir_store.GroupMembersUnreadable):
        await dir_store.list_groups("global", members=True, unbounded=True)
    assert _store_errors("list_groups", kind) == before + 1
    assert GROUPS_COPY not in box["redis"].gets                         # no Redis or memory fallback
    if how == "failing":
        assert "database error (RuntimeError" in caplog.text


@pytest.mark.asyncio
async def test_r5_2_an_empty_mongo_answer_is_an_answer(box) -> None:
    row = {"object_guid": "guid-Old", "sid": "S-old", "dn": "CN=Old", "cn": "Old", "member_user_guids": ["u1"]}
    dir_store._memory_groups["global"] = [row]  # noqa: SLF001
    box["redis"].kv[GROUPS_COPY] = json.dumps([row])
    assert await dir_store.list_groups("global", members=True, unbounded=True) == []


@pytest.mark.asyncio
@BROKEN
async def test_r5_2_rows_only_falls_back_loudly_and_never_carries_member_lists(box, monkeypatch, caplog, how) -> None:
    await _import(Finance=["u1"], HR=["u2"])
    errors, fallbacks = _store_errors("list_groups", "mongo_error"), _store_errors("list_groups", "fallback")
    _break_mongo(box, monkeypatch, how)
    with caplog.at_level(logging.WARNING, logger=dir_store.__name__):
        rows = await dir_store.list_groups("global", members=False, unbounded=True)
    assert sorted(r.sid for r in rows) == [FINANCE_SID, HR_SID]
    assert all(r.member_dns == [] and r.member_user_guids == [] and r.in_chain_user_guids is None for r in rows)
    assert _store_errors("list_groups", "fallback") == fallbacks + 1
    assert _store_errors("list_groups", "mongo_error") == errors + (how == "failing")
    assert "read from the redis copy" in caplog.text
    del box["redis"].kv[GROUPS_COPY]
    with caplog.at_level(logging.WARNING, logger=dir_store.__name__):
        assert len(await dir_store.list_groups("global", members=False, unbounded=True)) == 2
    assert "read from the memory copy" in caplog.text and _store_errors("list_groups", "fallback") == fallbacks + 2


@pytest.mark.asyncio
async def test_r5_2_rows_only_reads_mongo_without_the_member_lists(box) -> None:
    await _import()
    rows = await dir_store.list_groups("global", members=False, unbounded=True)
    assert [r.sid for r in rows] == [FINANCE_SID] and rows[0].member_user_guids == []
    query, projection = box["groups"].finds[-1]
    assert projection == dict.fromkeys(dir_store.MEMBER_FIELDS, 0)


@pytest.mark.asyncio
async def test_r5_2_load_snapshot_logs_and_counts_a_mongo_error(box, monkeypatch, caplog) -> None:
    await _import()

    class _Down:
        async def find_one(self, *_a, **_k):  # noqa: ANN002, ANN003
            raise RuntimeError("database not answering")

    monkeypatch.setattr(database_mod, "authenticated_collection",
                        lambda name: _Down() if name == dir_store.SNAPSHOT_COLLECTION else None)
    errors, fallbacks = _store_errors("load_snapshot", "mongo_error"), _store_errors("load_snapshot", "fallback")
    with caplog.at_level(logging.WARNING, logger=dir_store.__name__):
        snap = await dir_store.load_snapshot("global")
    assert snap is not None and snap.synced_at == SYNCED
    assert _store_errors("load_snapshot", "mongo_error") == errors + 1
    assert _store_errors("load_snapshot", "fallback") == fallbacks + 1
    assert "load_snapshot: database error (RuntimeError" in caplog.text and "read from the redis copy" in caplog.text


def test_r5_2_the_group_write_and_the_three_reads_swallow_no_database_error() -> None:
    for fn in (dir_store.replace_groups, dir_store.list_groups, dir_store.load_snapshot):
        assert not re.search(r"except Exception:\s*\n\s*pass\b", inspect.getsource(fn)), fn.__name__


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["absent", "first_write", "mid_loop"])
async def test_r5_2_a_failed_group_write_raises_and_leaves_the_copies(box, monkeypatch, how) -> None:
    await _import(OLD, Finance=["u1"], HR=["u2"])
    copy_before = box["redis"].kv[GROUPS_COPY]
    memory_before = copy.deepcopy(dir_store._memory_groups)  # noqa: SLF001
    kind = "mongo_absent" if how == "absent" else "mongo_error"
    before = _store_errors("replace_groups", kind)
    groups = box["groups"]
    if how == "absent":
        monkeypatch.setattr(database_mod, "authenticated_collection", lambda _name: None)
    else:
        groups.fail_update_at = groups.updates + (1 if how == "first_write" else 2)
    with pytest.raises(dir_store.GroupsNotSaved):
        await dir_store.replace_groups("global", _groups(NEW, Finance=["u1", "u3"], HR=["u2", "u3"]), synced_at=NEW)
    assert box["redis"].kv[GROUPS_COPY] == copy_before and dir_store._memory_groups == memory_before  # noqa: SLF001
    assert _store_errors("replace_groups", kind) == before + 1
    read_at = {d["cn"]: d["synced_at"] for d in groups.rows()}
    assert read_at == ({"Finance": NEW, "HR": OLD} if how == "mid_loop" else {"Finance": OLD, "HR": OLD})


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["absent", "first_write", "mid_loop"])
async def test_r5_2_a_failed_group_write_fails_the_sync_with_503_and_asks_for_no_index(ad, monkeypatch, how) -> None:
    docs = ad["groups_docs"]

    def _collection(name):  # noqa: ANN001, ANN202
        if name != dir_store.GROUPS_COLLECTION:
            return R2Collection(name, ad["mongo_writes"], docs)
        if how == "absent":
            return None
        return FakeGroupsCollection(docs, fail_update_at=1 if how == "first_write" else 2)

    monkeypatch.setattr(database_mod, "authenticated_collection", _collection)
    with pytest.raises(HTTPException) as err:
        await r2_sync(selected_group_dns=[VPN, CONTRACTORS])             # two picked groups: two writes
    assert err.value.status_code == 503 and err.value.detail == NOT_SAVED
    keys = [w[1][0] for w in ad["redis"].writes if w[1]]
    assert WANT not in keys and GROUPS_COPY not in keys                 # no request_rebuild, no Redis copy
    assert dir_store._memory_groups["global"] == ad["memory_before"][3]["global"]  # noqa: SLF001
    assert mi.current_generation("global") == 7 and ad["compiled"] == 0
    assert ("identity.sync_failed", True) in [(e, f.get("active")) for e, f in ad["published"]]
    assert any(a.get("action") == "directory_groups_sync_failed" for a in ad["audit"])
    assert len(docs) == (1 if how == "mid_loop" else 0)                 # the rows written before the failure


@pytest.mark.asyncio
async def test_r5_2_a_forced_rebuild_after_a_failed_group_write_shows_no_failed_group_as_fresh(box) -> None:
    await _import(OLD, Finance=["u1"], HR=["u2"])
    assert await mi.build_and_publish("global") == 1
    # The next sync saves its people, then the group write fails at its second row.
    await dir_store.save_snapshot("global", InventorySnapshot(users=list(MI_USERS), synced_at=NEW, selected_ou_dns=[STAFF]))
    box["groups"].fail_update_at = box["groups"].updates + 2
    with pytest.raises(dir_store.GroupsNotSaved):
        await dir_store.replace_groups("global", _groups(NEW, Finance=["u1", "u3"], HR=["u2", "u3"]), synced_at=NEW)
    box["groups"].fail_update_at = None
    pointer = json.loads(box["redis"].kv[CURRENT])
    pointer.pop("index_version")                                         # item 1 forces a rebuild
    box["redis"].kv[CURRENT] = json.dumps(pointer)
    mi.reset_for_tests()
    assert await mi.leader_tick() == [("global", 2)]
    hr, finance = mi.lookup_group("global", HR_SID, now=NOW), mi.lookup_group("global", FINANCE_SID, now=NOW)
    assert mi._cache["global"].groups[HR_SID]["synced_at"] == OLD          # noqa: SLF001  (not fresh)
    assert hr.stale is True and hr.allows_grant is False and hr.members == ("u2",)      # its old members, not empty
    assert finance.stale is False and finance.members == ("u1", "u3")


@pytest.mark.asyncio
@BROKEN
async def test_r5_2_the_index_build_refuses_when_members_cannot_be_read(box, monkeypatch, how) -> None:
    assert await mi_publish(MI_USERS, [mi_group("Finance", users=["u1"])]) == 1
    seq = box["redis"].kv["swg:identity:member_index:global:seq"]
    _break_mongo(box, monkeypatch, how)
    assert await mi.build_and_publish("global") is None
    assert box["redis"].kv["swg:identity:member_index:global:seq"] == seq      # no generation burned
    assert json.loads(box["redis"].kv[CURRENT])["generation"] == 1 and mi.current_generation("global") == 1
    assert mi.lookup_person("global", "u1").groups == (FINANCE_SID,)          # the last good index serves
    status = mi.status("global")
    assert status["loaded"] is True and status["not_loaded_reason"] == "members_unreadable"
    assert _not_loaded_events(box)[-1] == {"active": True, "reason": "members_unreadable"}
    _mend_mongo(box, monkeypatch)
    assert await mi.build_and_publish("global") == 2
    assert _not_loaded_events(box)[-1] == {"active": False} and mi.status("global")["not_loaded_reason"] is None


@pytest.mark.asyncio
@BROKEN
async def test_r5_2_access_resolve_grants_nobody_when_members_cannot_be_read(box, monkeypatch, how) -> None:
    from sidecar.app.access import resolve

    await _import()
    subjects, _ = await resolve.resolve_ad_group_members("global", FINANCE_SID)
    assert subjects == ["alice"]
    _break_mongo(box, monkeypatch, how)
    subjects, predicates = await resolve.resolve_ad_group_members("global", FINANCE_SID)
    assert subjects == [] and predicates == [UNREADABLE]


@pytest.mark.asyncio
@BROKEN
async def test_r5_2_ai_pack_group_logins_raise_and_group_exceptions_drop_as_directory_unreadable(
        box, monkeypatch, how) -> None:
    from sidecar.app.ai_pack import policy_store
    from sidecar.app.ai_pack.policy_model import ExceptionRule, StoredPolicy

    await _import()
    assert await policy_store.group_logins(["guid-Finance"]) == {"guid-Finance": ["alice"]}
    _break_mongo(box, monkeypatch, how)
    with pytest.raises(dir_store.GroupMembersUnreadable):
        await policy_store.group_logins(["guid-Finance"])
    rule = ExceptionRule(id="ex_0a1b2c3d", kind="group", subject="guid-Finance", reasons=["classification"],
                         expires_at=time.time() + 3600, why="w", created_at=1.0, created_by="a")
    assert await policy_store._logins_for_stored(StoredPolicy(exceptions=[rule]), time.time(), 5.0) == {}  # noqa: SLF001
    assert policy_store.dropped_groups() == {"guid-Finance": policy_store.DIRECTORY_UNREADABLE}


@pytest.mark.asyncio
async def test_r5_2_the_console_group_rows_carry_no_member_lists(box) -> None:
    await _import()
    (row,) = await dsvc.list_directory_groups("global")
    assert not set(dir_store.MEMBER_FIELDS) & set(row) and row["sid"] == FINANCE_SID and row["member_count"] == 1


def test_r5_2_every_not_loaded_reason_is_reported() -> None:
    source = Path(mi.__file__).read_text(encoding="utf-8")
    assert set(re.findall(r'report_not_loaded\(tid, "([a-z_]+)"\)', source)) == set(mi.NOT_LOADED_REASONS)


# --- directory guidance names the console's own pages (CTO slice-14 rulings Q-1 / Q-A; RULING (CTO) W11 HEADS) ----
# Inbox guidance is also the "what to do" of the alert mails (notifications/dispatch.py:51), so it is read outside
# the console: it names the console's pages as the CTO ruled ("People & devices › Directory", "Service status"),
# never the old "Identity › Directory" or "Health", and says "appliance", never "box".
DIRECTORY_PAGE = "People & devices › Directory"
STATUS_PAGE = "Service status"
DIRECTORY_GUIDANCE_IDS = (
    "identity.sync_failed", "identity.directory_drift", "identity.groups_kept_previous", "identity.groups_stale",
    "identity.group_index_not_loaded", "identity.directory_over_envelope",
)


def test_r5_3_directory_guidance_names_the_console_pages() -> None:
    from sidecar.app.notifications.inbox import GUIDANCE

    for event_id in DIRECTORY_GUIDANCE_IDS:
        title, text = GUIDANCE[event_id]
        assert DIRECTORY_PAGE in text, event_id
        assert "Identity ›" not in text and "Health" not in text, event_id
        assert "box" not in title and "box" not in text, event_id
    assert GUIDANCE["identity.group_index_not_loaded"][1] == (
        "The appliance could not build the group index from the saved directory import. Group rules use the last "
        "good index if there is one (its block rules apply, its allow rules stop after the stale limit); without "
        "one, no group rule matches anyone. Check the database on Service status, then run a sync "
        "(People & devices › Directory)."
    )


def test_r5_3_directory_error_codes_name_the_console_page() -> None:
    from sidecar.app.error_codes.catalog import ERROR_CATALOG

    for code in ("AMS-1002", "AMS-1004"):
        text = ERROR_CATALOG[code].what_to_check_en
        assert DIRECTORY_PAGE in text and "Identity ›" not in text, code
        text_fr = ERROR_CATALOG[code].what_to_check_fr  # fr-FR common.json: "Personnes et appareils" › "Annuaire"
        assert "Personnes et appareils › Annuaire" in text_fr and "Identité ›" not in text_fr, code


def test_r5_3_the_over_envelope_texts_say_appliance() -> None:
    import inspect

    from sidecar.app.directory_sync import service
    from sidecar.app.notifications.catalog import EVENT_CATALOG

    assert "box" not in str(EVENT_CATALOG["identity.directory_over_envelope"])
    src = inspect.getsource(service._fail_over_envelope)
    assert "larger than this appliance supports" in src and "this box" not in src
