"""W8 slice 3 (plan §3.3, E-07 to E-12, E-31, E-32): the directory member index.

The background leader builds ``swg:identity:member_index:{tenant}:{gen}`` after a sync: user GUID →
group ids (nested groups expanded with a cycle guard, disabled accounts dropped) and sAMAccountName by
domain → GUID. Every worker keeps the current generation in memory and swaps it on a pub/sub message
or a ≤ 30 s poll; a lookup makes no network call. Lookups report data (``allows_apply``,
``allows_grant``, ``partial``, ``missing_in_directory``); verdicts are slice 6.

No CN fallback: a member without a GUID is "not in directory" (``access/resolve.py`` keeps its own
fallback for its current callers; the index never uses it).
"""

from __future__ import annotations

import asyncio
import inspect
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.directory_sync import store as dir_store
from sidecar.app.directory_sync.models import DirectoryGroupRecord, InventoryRecord, InventorySnapshot
from sidecar.app.identity import member_index as mi
from sidecar.tests.fake_directory_groups import FakeGroupsCollection

DOMAIN = "DC=corp,DC=example"
STAFF = f"OU=Staff,{DOMAIN}"
GROUPS = f"OU=Groups,{DOMAIN}"
NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)


def _iso(dt: datetime) -> str:
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _user(guid: str, sam: str, *, disabled: bool = False, ou: str = STAFF) -> InventoryRecord:
    return InventoryRecord(object_guid=guid, kind="user", name=sam, ou_dn=ou, last_seen="t",
                           samaccountname=sam, disabled=disabled)


def _group(cn: str, *, users=(), groups=(), truncated=False, count=None, deleted=None, sid=None,
           dn=None, extra_dns=()) -> DirectoryGroupRecord:
    member_dns = [f"CN={g},{GROUPS}" for g in groups] + list(extra_dns)
    return DirectoryGroupRecord(
        object_guid=f"guid-{cn}", sid=sid or f"S-1-5-21-7-{cn}", dn=dn or f"CN={cn},{GROUPS}", cn=cn,
        member_dns=member_dns, member_user_guids=list(users),
        member_count=count if count is not None else len(users) + len(member_dns),
        truncated=truncated, deleted_in_ad_at=deleted,
    )


class _Redis:
    """In-memory Redis for the index keys (get/set/incr/expire/publish/hset/hgetall/delete/exists)."""

    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.ttl: dict[str, int] = {}
        self.published: list[tuple[str, str]] = []
        self.gets: list[str] = []

    async def get(self, key):
        self.gets.append(key)
        return self.kv.get(key)

    async def set(self, key, value, ex=None, nx=False):
        self.kv[key] = value
        return True

    async def incr(self, key):
        self.kv[key] = str(int(self.kv.get(key, "0")) + 1)
        return int(self.kv[key])

    async def expire(self, key, seconds):
        self.ttl[key] = seconds
        return True

    async def publish(self, channel, message):
        self.published.append((channel, message))
        return 1

    async def hset(self, key, field=None, value=None, mapping=None):
        h = self.hashes.setdefault(key, {})
        if mapping:
            h.update(mapping)
        if field is not None:
            h[field] = value
        return 1

    async def hgetall(self, key):
        return dict(self.hashes.get(key, {}))

    async def delete(self, *keys):
        for k in keys:
            self.kv.pop(k, None)
        return 1

    async def exists(self, *keys):  # round 5: the leader checks a generation it has read once
        return sum(1 for k in keys if k in self.kv)


class _NoNetwork:
    def __getattr__(self, name):
        raise AssertionError(f"a lookup touched Redis ({name})")


@pytest.fixture
def box(monkeypatch: pytest.MonkeyPatch):
    dir_store.reset_memory_store()
    mi.reset_for_tests()
    redis = _Redis()
    groups = FakeGroupsCollection()  # round 5: Mongo is the only copy of the member lists
    held: dict[str, Any] = {"value": False}

    async def _held():
        return held["value"]

    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(database_mod, "authenticated_collection",
                        lambda name: groups if name == dir_store.GROUPS_COLLECTION else None)
    monkeypatch.setattr(database_mod, "background_leader", True)
    monkeypatch.setattr(mi, "_sync_held", _held)
    monkeypatch.setattr(mi, "_utcnow", lambda: NOW)
    notified: list[tuple[str, dict[str, Any]]] = []

    async def _notify(event_id, **fields):  # round 3b: the leader's identity.groups_stale
        notified.append((event_id, fields))

    monkeypatch.setattr(mi, "_publish", _notify, raising=False)
    yield {"redis": redis, "held": held, "notified": notified, "groups": groups}
    mi.reset_for_tests()
    dir_store.reset_memory_store()


async def _publish(users, groups, *, synced_at: datetime = NOW - timedelta(hours=1)) -> int | None:
    for g in groups:  # one sync reads people and groups (round 3b: a group's own read ages too)
        g.synced_at = g.synced_at or _iso(synced_at)
    await dir_store.save_snapshot("global", InventorySnapshot(users=list(users), synced_at=_iso(synced_at),
                                                             selected_ou_dns=[STAFF]))
    await dir_store.replace_groups("global", list(groups), synced_at=_iso(synced_at))
    return await mi.build_and_publish("global")


def _as_new_worker() -> None:
    """Forget the in-memory generation, as a worker that has not loaded it yet."""
    mi.reset_for_tests(keep_tenants=True)


USERS = [_user("u1", "alice"), _user("u2", "bob"), _user("u3", "carol")]


# --- basic shape ------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_index_maps_people_to_groups_and_sam_to_guid(box) -> None:
    gen = await _publish(USERS, [_group("Finance", users=["u1", "u2"]), _group("HR", users=["u3"])])
    assert gen == 1
    raw = box["redis"].kv[f"swg:identity:member_index:global:{gen}"]
    doc = mi.decode_index(raw)  # W11 round 4: v2, a JSON header and a compressed body
    assert doc["generation"] == 1 and doc["built_at"] and doc["directory_synced_at"]
    stored = mi.MemberIndex.from_doc(doc)
    assert stored.memberships()["u1"] == ("S-1-5-21-7-Finance",)
    assert stored.sam_by_domain["corp.example"]["alice"] == "u1"
    look = mi.lookup_person("global", "u1")
    assert look.in_directory and look.allows_apply and not look.stale
    assert look.groups == ("S-1-5-21-7-Finance",)
    assert look.allow_groups == ("S-1-5-21-7-Finance",)
    assert look.generation == 1
    sam = mi.resolve_sam("global", "CORP.example", "Alice")
    assert sam.user_guid == "u1" and sam.reason == "ok"


@pytest.mark.asyncio
async def test_lookups_make_no_network_call(box, monkeypatch) -> None:
    await _publish(USERS, [_group("Finance", users=["u1"])])
    monkeypatch.setattr(database_mod, "redis_client", _NoNetwork())
    assert mi.lookup_person("global", "u1").groups == ("S-1-5-21-7-Finance",)
    assert mi.lookup_group("global", "S-1-5-21-7-Finance").members == ("u1",)
    assert mi.resolve_sam("global", "corp.example", "alice").user_guid == "u1"
    assert inspect.iscoroutinefunction(mi.lookup_person) is False
    assert inspect.iscoroutinefunction(mi.lookup_group) is False
    assert inspect.iscoroutinefunction(mi.resolve_sam) is False


@pytest.mark.asyncio
async def test_only_the_leader_builds(box, monkeypatch) -> None:
    monkeypatch.setattr(database_mod, "background_leader", False)
    assert await _publish(USERS, [_group("Finance", users=["u1"])]) is None
    assert not [k for k in box["redis"].kv if k.startswith("swg:identity:member_index:")]


# --- T-S-07 deleted group -----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_t_s_07_deleted_group_has_no_members_and_is_flagged_missing(box) -> None:
    await _publish(USERS, [_group("Finance", users=["u1"]), _group("Old-Project", users=["u2"])])
    assert "S-1-5-21-7-Old-Project" in mi.lookup_person("global", "u2").groups
    # Next sync: the group is gone from AD (replace_groups soft-deletes it).
    await _publish(USERS, [_group("Finance", users=["u1"])], synced_at=NOW - timedelta(minutes=5))
    g = mi.lookup_group("global", "S-1-5-21-7-Old-Project")
    assert g.missing_in_directory is True
    assert g.members == () and g.allow_members == ()
    assert g.allows_grant is False
    assert mi.lookup_person("global", "u2").groups == ()


@pytest.mark.asyncio
async def test_t_s_07_soft_deleted_row_keeps_its_deleted_date(box) -> None:
    # Round 5: the row a past replace_groups soft-deleted, in Mongo (the only copy of the member lists).
    gone = _group("Gone", users=["u2"], deleted="2026-12-20T08:00:00Z")
    box["groups"].docs.append({"_id": "oid-gone", **gone.to_dict(), "tenant_id": "global"})
    await _publish(USERS, [_group("Finance", users=["u1"])])
    g = mi.lookup_group("global", "S-1-5-21-7-Gone")
    assert g.missing_in_directory is True and g.deleted_in_ad_at == "2026-12-20T08:00:00Z"
    assert g.members == ()
    assert mi.lookup_person("global", "u2").groups == ()


@pytest.mark.asyncio
async def test_t_s_07_unknown_group_id_is_missing_in_directory(box) -> None:
    await _publish(USERS, [_group("Finance", users=["u1"])])
    g = mi.lookup_group("global", "S-1-5-21-7-NeverSeen")
    assert g.found is False and g.missing_in_directory is True and g.members == ()


# --- T-S-08 renamed group -----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_t_s_08_renamed_group_keeps_members_by_sid_and_updates_the_name(box) -> None:
    sid = "S-1-5-21-7-1105"
    await _publish(USERS, [_group("Finance", users=["u1"], sid=sid),
                           _group("All-Staff", groups=["Finance"], users=["u3"])])
    assert mi.lookup_group("global", sid).name == "Finance"
    assert set(mi.lookup_person("global", "u1").groups) == {sid, "S-1-5-21-7-All-Staff"}
    renamed_dn = f"CN=Finance-EU,{GROUPS}"
    await _publish(USERS, [_group("Finance-EU", users=["u1"], sid=sid, dn=renamed_dn),
                           _group("All-Staff", extra_dns=[renamed_dn], users=["u3"])],
                   synced_at=NOW - timedelta(minutes=5))
    g = mi.lookup_group("global", sid)
    assert g.name == "Finance-EU" and g.missing_in_directory is False
    assert g.members == ("u1",)
    assert set(mi.lookup_person("global", "u1").groups) == {sid, "S-1-5-21-7-All-Staff"}
    # The object GUID finds the same group.
    assert mi.lookup_group("global", "GUID-FINANCE-EU".lower()).members == ("u1",)


# --- T-S-09 stale directory, Redis down -----------------------------------------------------------


@pytest.mark.asyncio
async def test_t_s_09_older_than_24h_allows_stop_blocks_stay(box) -> None:
    await _publish(USERS, [_group("Finance", users=["u1"])], synced_at=NOW - timedelta(hours=25))
    look = mi.lookup_person("global", "u1")
    assert look.stale is True and look.allows_apply is False
    assert look.groups == ("S-1-5-21-7-Finance",)   # blocks still know the member
    assert look.allow_groups == ()
    g = mi.lookup_group("global", "S-1-5-21-7-Finance")
    assert g.stale is True and g.allows_grant is False and g.allow_members == () and g.members == ("u1",)


@pytest.mark.asyncio
async def test_t_s_09_within_24h_is_fresh(box) -> None:
    await _publish(USERS, [_group("Finance", users=["u1"])], synced_at=NOW - timedelta(hours=23))
    assert mi.lookup_person("global", "u1").allows_apply is True


@pytest.mark.asyncio
async def test_t_s_09_stale_limit_is_configurable(box, monkeypatch) -> None:
    await _publish(USERS, [_group("Finance", users=["u1"])], synced_at=NOW - timedelta(hours=25))
    monkeypatch.setattr(config_mod, "GROUP_POLICY_MAX_STALE_HOURS", 48)
    assert mi.lookup_person("global", "u1").allows_apply is True
    monkeypatch.setattr(config_mod, "GROUP_POLICY_MAX_STALE_HOURS", 2)
    assert mi.lookup_person("global", "u1").allows_apply is False


def test_t_s_09_stale_hours_default_is_24(monkeypatch) -> None:
    monkeypatch.delenv("GROUP_POLICY_MAX_STALE_HOURS", raising=False)
    assert config_mod.parse_group_policy_max_stale_hours(None) == 24
    assert config_mod.parse_group_policy_max_stale_hours("") == 24
    assert config_mod.parse_group_policy_max_stale_hours("48") == 48
    # A value that cannot be read, or below one hour, falls back to the default (never "never stale").
    assert config_mod.parse_group_policy_max_stale_hours("soon") == 24
    assert config_mod.parse_group_policy_max_stale_hours("0") == 24
    assert config_mod.parse_group_policy_max_stale_hours("-5") == 24


@pytest.mark.asyncio
async def test_t_s_09_unreadable_sync_time_counts_as_stale(box) -> None:
    await _publish(USERS, [_group("Finance", users=["u1"])])
    key = "swg:identity:member_index:global:1"
    doc = mi.decode_index(box["redis"].kv[key])
    doc["directory_synced_at"] = "not-a-date"
    box["redis"].kv[key] = mi.encode_index(doc)
    _as_new_worker()
    assert await mi.refresh("global") is True
    assert mi.lookup_person("global", "u1").allows_apply is False


@pytest.mark.asyncio
async def test_t_s_09_redis_down_keeps_the_last_good_generation(box, monkeypatch) -> None:
    await _publish(USERS, [_group("Finance", users=["u1"])])
    monkeypatch.setattr(database_mod, "redis_client", None)
    assert await mi.refresh("global") is False
    look = mi.lookup_person("global", "u1")
    assert look.in_directory and look.generation == 1 and look.groups == ("S-1-5-21-7-Finance",)


@pytest.mark.asyncio
async def test_t_s_09_redis_errors_keep_the_last_good_generation(box, monkeypatch) -> None:
    import redis.exceptions

    await _publish(USERS, [_group("Finance", users=["u1"])])

    async def _boom(*_a, **_k):
        raise redis.exceptions.ConnectionError("redis gone")

    monkeypatch.setattr(box["redis"], "get", _boom)
    assert await mi.refresh("global") is False
    assert mi.lookup_person("global", "u1").generation == 1


@pytest.mark.asyncio
async def test_t_s_09_no_index_means_not_in_directory_for_everyone(box, monkeypatch) -> None:
    monkeypatch.setattr(database_mod, "redis_client", None)
    assert await mi.refresh("global") is False
    look = mi.lookup_person("global", "u1")
    assert look.in_directory is False and look.reason == "no_index"
    assert look.allows_apply is False and look.groups == ()
    assert mi.resolve_sam("global", "corp.example", "alice").user_guid is None
    g = mi.lookup_group("global", "S-1-5-21-7-Finance")
    assert g.allows_grant is False and g.members == ()


@pytest.mark.asyncio
async def test_t_s_09_failed_publish_keeps_the_previous_pointer(box, monkeypatch) -> None:
    import redis.exceptions

    await _publish(USERS, [_group("Finance", users=["u1"])])
    real_set = box["redis"].set

    async def _set(key, value, **kw):
        if key.endswith(":current"):
            raise redis.exceptions.ConnectionError("redis gone")
        return await real_set(key, value, **kw)

    monkeypatch.setattr(box["redis"], "set", _set)
    with pytest.raises(redis.exceptions.ConnectionError):
        await _publish(USERS, [_group("Finance", users=["u1", "u2"])])
    assert json.loads(box["redis"].kv["swg:identity:member_index:global:current"])["generation"] == 1
    assert mi.lookup_person("global", "u2").groups == ()


# --- T-S-10 generation swap -----------------------------------------------------------------------


def test_t_s_10_poll_interval_is_at_most_30s() -> None:
    assert 0 < mi.POLL_SECONDS <= 30


@pytest.mark.asyncio
async def test_t_s_10_pubsub_message_swaps_the_generation(box) -> None:
    await _publish(USERS, [_group("Finance", users=["u1"])])
    _as_new_worker()
    await mi.refresh("global")
    assert mi.current_generation("global") == 1
    # Another box builds generation 2; this worker hears the message.
    await dir_store.replace_groups("global", [_group("Finance", users=["u1", "u2"])], synced_at=_iso(NOW))
    monkey_cache = dict(mi._cache)  # noqa: SLF001 — the other box's build must not touch this worker
    gen2 = await mi.build_and_publish("global")
    mi._cache.clear()  # noqa: SLF001
    mi._cache.update(monkey_cache)  # noqa: SLF001
    assert mi.current_generation("global") == 1
    channel, message = box["redis"].published[-1]
    assert channel == mi.CHANNEL
    await mi.handle_event(message)
    assert mi.current_generation("global") == gen2 == 2
    assert "S-1-5-21-7-Finance" in mi.lookup_person("global", "u2").groups


@pytest.mark.asyncio
async def test_t_s_10_poll_swaps_without_a_message(box) -> None:
    await _publish(USERS, [_group("Finance", users=["u1"])])
    _as_new_worker()
    await mi.poll_once()
    assert mi.current_generation("global") == 1


@pytest.mark.asyncio
async def test_t_s_10_same_generation_is_not_downloaded_again(box) -> None:
    await _publish(USERS, [_group("Finance", users=["u1"])])
    box["redis"].gets.clear()
    assert await mi.refresh("global") is False
    assert box["redis"].gets == ["swg:identity:member_index:global:current"]


@pytest.mark.asyncio
async def test_t_s_10_bad_message_is_ignored(box) -> None:
    await _publish(USERS, [_group("Finance", users=["u1"])])
    for bad in ("", "not json", json.dumps({"generation": 9}), json.dumps(["x"])):
        await mi.handle_event(bad)
    assert mi.current_generation("global") == 1


@pytest.mark.asyncio
async def test_t_s_10_old_generation_expires_after_a_swap(box) -> None:
    await _publish(USERS, [_group("Finance", users=["u1"])])
    await _publish(USERS, [_group("Finance", users=["u2"])])
    assert box["redis"].ttl.get("swg:identity:member_index:global:1", 0) > 0
    assert "swg:identity:member_index:global:2" not in box["redis"].ttl


# --- T-S-11 nested groups with a cycle -------------------------------------------------------------


@pytest.mark.asyncio
async def test_t_s_11_nested_groups_expand_and_a_cycle_terminates(box) -> None:
    groups = [
        _group("Finance", users=["u1"], groups=["Finance-Paris"]),
        _group("Finance-Paris", users=["u3"], groups=["Finance"]),   # cycle back to the parent
        _group("Paris-Desk", users=["u2"], groups=["Finance-Paris"]),
    ]
    await asyncio.wait_for(_publish(USERS, groups), timeout=5)
    fin, paris, desk = "S-1-5-21-7-Finance", "S-1-5-21-7-Finance-Paris", "S-1-5-21-7-Paris-Desk"
    assert set(mi.lookup_person("global", "u1").groups) == {fin, paris, desk}
    assert set(mi.lookup_person("global", "u3").groups) == {fin, paris, desk}
    assert set(mi.lookup_person("global", "u2").groups) == {desk}
    assert set(mi.lookup_group("global", fin).members) == {"u1", "u3"}


# --- T-S-12 truncated group -----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_t_s_12_truncated_group_allows_grant_nobody_blocks_know_members(box) -> None:
    big = _group("Everyone-Big", users=["u1", "u2"], truncated=True, count=5040,
                 extra_dns=[f"CN=x{i},{STAFF}" for i in range(5000)])
    await _publish(USERS, [big])
    g = mi.lookup_group("global", "S-1-5-21-7-Everyone-Big")
    assert g.truncated is True and g.partial is True
    assert g.members_known == 5000 and g.member_count == 5040
    # W11 F3: the 4998 member DNs that are neither an indexed person nor an imported group are counted too.
    assert g.partial_reason == ["truncated", "members_unresolved"] and g.members_unresolved == 4998
    assert g.partial_label == "partial: 5000 of 5040; 4998 members unresolved"
    assert g.allows_grant is False and g.allow_members == ()
    assert set(g.members) == {"u1", "u2"}
    look = mi.lookup_person("global", "u1")
    assert "S-1-5-21-7-Everyone-Big" in look.groups
    assert "S-1-5-21-7-Everyone-Big" not in look.allow_groups


@pytest.mark.asyncio
async def test_t_s_12_membership_only_through_a_truncated_child_grants_no_allow(box) -> None:
    groups = [_group("All", users=["u1"], groups=["Huge"]),
              _group("Huge", users=["u3"], truncated=True, count=6000)]
    await _publish(USERS, groups)
    all_id = "S-1-5-21-7-All"
    # W11 round 3b (CTO: one truncation rule): a truncated nested group means All allows nobody, its
    # direct member u1 included; the block still knows both.
    alice = mi.lookup_person("global", "u1")
    assert all_id in alice.groups and all_id not in alice.allow_groups
    carol = mi.lookup_person("global", "u3")
    assert all_id in carol.groups and all_id not in carol.allow_groups
    g = mi.lookup_group("global", all_id)
    assert g.truncated is False and g.partial is True and g.allows_grant is False
    assert g.allow_members == () and set(g.members) == {"u1", "u3"}


# --- T-S-22 mass-removal hold -----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_t_s_22_sync_held_keeps_the_last_good_generation(box) -> None:
    await _publish(USERS, [_group("Finance", users=["u1", "u2"])])
    box["held"]["value"] = True
    assert await _publish(USERS[:1], [_group("Finance", users=["u1"])]) is None
    assert json.loads(box["redis"].kv["swg:identity:member_index:global:current"])["generation"] == 1
    _as_new_worker()
    await mi.refresh("global")
    assert mi.lookup_person("global", "u2").groups == ("S-1-5-21-7-Finance",)


@pytest.mark.asyncio
async def test_t_s_22_unknown_hold_state_also_keeps_the_last_good_generation(box) -> None:
    await _publish(USERS, [_group("Finance", users=["u1"])])
    box["held"]["value"] = None   # the inbox could not be read
    assert await _publish(USERS, [_group("Finance", users=["u2"])]) is None
    assert mi.current_generation("global") == 1


@pytest.mark.asyncio
async def test_t_s_22_hold_cleared_publishes_again(box) -> None:
    await _publish(USERS, [_group("Finance", users=["u1"])])
    box["held"]["value"] = True
    assert await _publish(USERS, [_group("Finance", users=["u2"])]) is None
    box["held"]["value"] = False
    assert await _publish(USERS, [_group("Finance", users=["u2"])]) == 2


@pytest.mark.asyncio
async def test_t_s_22_hold_reader_reads_the_inbox_row(monkeypatch) -> None:
    from sidecar.app.notifications import inbox

    class _Coll:
        def __init__(self, doc):
            self.doc = doc

        async def find_one(self, *_a, **_k):
            return self.doc

    monkeypatch.setattr(inbox, "_coll", lambda: _Coll({"_id": "evt:identity.sync_held", "state": inbox.OPEN}))
    assert await mi._sync_held() is True  # noqa: SLF001
    monkeypatch.setattr(inbox, "_coll", lambda: _Coll(None))
    assert await mi._sync_held() is False  # noqa: SLF001
    monkeypatch.setattr(inbox, "_coll", lambda: None)
    assert await mi._sync_held() is None  # noqa: SLF001


# --- T-S-23 disabled account ------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_t_s_23_r2_f2_disabled_account_keeps_its_blocks_and_gets_no_allows(box) -> None:
    """W11 F2: a disabled account stays in the index for blocks (its known groups) and gets no allows."""
    users = [_user("u1", "alice"), _user("u2", "bob", disabled=True)]
    blocking = _group("Blocked-Sites", users=["u2"])
    await _publish(users, [_group("Finance", users=["u1", "u2"]), blocking])
    bob = mi.lookup_person("global", "u2")
    assert bob.in_directory is True and bob.reason == "disabled"
    assert set(bob.groups) == {"S-1-5-21-7-Finance", "S-1-5-21-7-Blocked-Sites"}
    assert bob.allow_groups == () and bob.allows_apply is False
    assert mi.resolve_sam("global", "corp.example", "bob").user_guid == "u2"   # the login still resolves
    fin = mi.lookup_group("global", "S-1-5-21-7-Finance")
    assert set(fin.members) == {"u1", "u2"} and fin.allow_members == ("u1",)
    assert mi.lookup_group("global", "S-1-5-21-7-Blocked-Sites").members == ("u2",)
    stored = mi.MemberIndex.from_value(box["redis"].kv["swg:identity:member_index:global:1"])
    assert stored.allow_memberships()["u2"] == () and "bob" in stored.sam_by_domain["corp.example"]
    alice = mi.lookup_person("global", "u1")
    assert alice.reason == "ok" and alice.allow_groups == ("S-1-5-21-7-Finance",)


# --- W11 F3: members the index cannot place -------------------------------------------------------------


@pytest.mark.asyncio
async def test_r2_f3_unresolved_members_are_counted_and_make_the_group_partial(box) -> None:
    outsider = f"CN=dave,OU=External,{DOMAIN}"
    foreign = f"CN=Partners,OU=Elsewhere,{DOMAIN}"   # a nested group the box did not import
    g = _group("Mixed", users=["u1"], groups=["HR"], extra_dns=[f"CN=alice,{STAFF}", outsider, foreign])
    await _publish(USERS, [g, _group("HR", users=["u3"])])
    stored = mi.MemberIndex.from_value(box["redis"].kv["swg:identity:member_index:global:1"])
    assert stored.groups["S-1-5-21-7-Mixed"]["members_unresolved"] == 2
    look = mi.lookup_group("global", "S-1-5-21-7-Mixed")
    assert look.members_unresolved == 2 and look.partial_reason == ["members_unresolved"]
    assert look.partial is True and look.truncated is False
    assert look.partial_label == "partial: 2 members unresolved"
    assert look.allows_grant is True                  # visibility: the placed members keep their allows
    hr = mi.lookup_group("global", "S-1-5-21-7-HR")
    assert hr.partial is False and hr.partial_reason == [] and hr.members_unresolved == 0 and hr.partial_label == ""


@pytest.mark.asyncio
async def test_r2_f3_nested_truncation_has_a_label_too(box) -> None:
    await _publish(USERS, [_group("All", users=["u1"], groups=["Huge"]),
                           _group("Huge", users=["u3"], truncated=True, count=6000)])
    g = mi.lookup_group("global", "S-1-5-21-7-All")
    assert g.partial_reason == ["nested_truncated"] and g.partial is True
    assert g.partial_label == "partial: nested group truncated"


@pytest.mark.asyncio
async def test_r2_f3_people_read_through_a_pick_are_placed_by_dn(box) -> None:
    dave_dn = f"CN=dave,OU=External,{DOMAIN}"
    dave = InventoryRecord(object_guid="u9", kind="user", name="dave", ou_dn=f"OU=External,{DOMAIN}",
                           last_seen="t", samaccountname="dave", source="picked_group",
                           picked_by=[f"CN=VPN,{GROUPS}"], dn=dave_dn)
    await _publish([*USERS, dave], [_group("VPN", users=["u1"], extra_dns=[f"CN=alice,{STAFF}", dave_dn])])
    g = mi.lookup_group("global", "S-1-5-21-7-VPN")
    assert set(g.members) == {"u1", "u9"} and set(g.allow_members) == {"u1", "u9"}
    assert g.members_unresolved == 0 and g.partial is False
    assert mi.status("global")["people_through_picked_groups"] == 1


# --- W11 F4: NetBIOS names only through the forest's crossRef map ---------------------------------------


async def _publish_forest(users, *, netbios: dict[str, str] | None) -> None:
    snap = InventorySnapshot(users=list(users), synced_at=_iso(NOW - timedelta(hours=1)), selected_ou_dns=[STAFF])
    if netbios is not None:
        snap.netbios_to_dns = dict(netbios)
    await dir_store.save_snapshot("global", snap)
    await dir_store.replace_groups("global", [], synced_at=_iso(NOW))
    await mi.build_and_publish("global")


@pytest.mark.asyncio
async def test_r2_f4_netbios_name_resolves_through_the_map(box) -> None:
    await _publish_forest(USERS, netbios={"corp": "corp.example"})
    assert mi.resolve_sam("global", "CORP", "alice").user_guid == "u1"
    assert mi.resolve_sam("global", "corp.example", "alice").user_guid == "u1"
    assert mi.status("global")["netbios_readable"] is True


@pytest.mark.asyncio
async def test_r2_f4_child_domain(box) -> None:
    child = "DC=emea,DC=corp,DC=example"
    users = [*USERS, _user("u7", "dave", ou=f"OU=Staff,{child}")]
    await _publish_forest(users, netbios={"corp": "corp.example", "emea": "emea.corp.example"})
    assert mi.resolve_sam("global", "EMEA", "dave").user_guid == "u7"
    assert mi.resolve_sam("global", "CORP", "dave").reason == "not_in_directory"


@pytest.mark.asyncio
async def test_r2_f4_no_map_means_netbios_logins_are_not_in_directory(box) -> None:
    await _publish_forest(USERS, netbios=None)
    assert mi.resolve_sam("global", "CORP", "alice").reason == "not_in_directory"
    assert mi.resolve_sam("global", "corp.example", "alice").user_guid == "u1"   # DNS domains still work
    assert mi.status("global")["netbios_readable"] is False


def test_r2_f4_an_index_without_the_map_reads_as_empty() -> None:
    index = mi.MemberIndex.from_doc({"version": mi.INDEX_VERSION, "tenant": "global", "generation": 3,
                                     "built_at": "t", "directory_synced_at": None})
    assert index.netbios_to_dns == {}
    assert mi.INDEX_VERSION == 2  # W11 round 4: the compact v2 index


@pytest.mark.asyncio
async def test_r2_f4_a_netbios_name_equal_to_another_domains_first_label_is_not_guessed(box) -> None:
    sales = "DC=sales,DC=corp,DC=example"
    users = [*USERS, _user("u8", "erin", ou=f"OU=Staff,{sales}")]
    await _publish_forest(users, netbios={"corp": "corp.example"})          # no row for SALES
    assert mi.resolve_sam("global", "SALES", "erin").reason == "not_in_directory"
    assert mi.resolve_sam("global", "sales.corp.example", "erin").user_guid == "u8"
    await _publish_forest(users, netbios={})
    assert mi.resolve_sam("global", "CORP", "alice").reason == "not_in_directory"   # "corp" is a first label


# --- no CN fallback, member without a GUID ---------------------------------------------------------


@pytest.mark.asyncio
async def test_cn_fallback_is_never_used_for_the_index(box, monkeypatch) -> None:
    from sidecar.app.access import resolve as access_resolve

    def _refuse(*_a, **_k):
        raise AssertionError("the member index must not call access.resolve")

    monkeypatch.setattr(access_resolve, "_resolve_ad_group", _refuse)
    monkeypatch.setattr(access_resolve, "resolve_ad_group_members", _refuse)
    # Members known only by DN (outside the synced OUs): resolve.py would turn CN=dave into "dave".
    outsider = _group("Contractors", extra_dns=[f"CN=dave,OU=External,{DOMAIN}", f"CN=alice,OU=External,{DOMAIN}"])
    await _publish(USERS, [outsider])
    g = mi.lookup_group("global", "S-1-5-21-7-Contractors")
    assert g.members == () and g.allow_members == ()
    assert mi.resolve_sam("global", "corp.example", "dave").reason == "not_in_directory"
    assert "S-1-5-21-7-Contractors" not in mi.lookup_person("global", "u1").groups


@pytest.mark.asyncio
async def test_member_without_a_guid_is_not_in_directory(box) -> None:
    users = [_user("", "ghost"), _user("u1", "alice")]
    await _publish(users, [_group("Finance", users=["u1"])])
    assert mi.resolve_sam("global", "corp.example", "ghost").reason == "not_in_directory"
    assert mi.lookup_person("global", "").in_directory is False


@pytest.mark.asyncio
async def test_same_sam_twice_in_one_domain_is_ambiguous(box) -> None:
    users = [_user("u1", "alice"), _user("u9", "Alice", ou=f"OU=Other,{DOMAIN}")]
    await _publish(users, [])
    sam = mi.resolve_sam("global", "corp.example", "alice")
    assert sam.user_guid is None and sam.reason == "ambiguous"


@pytest.mark.asyncio
async def test_sam_in_another_domain_is_not_matched(box) -> None:
    await _publish(USERS, [])
    assert mi.resolve_sam("global", "other.example", "alice").reason == "not_in_directory"
    assert mi.resolve_sam("global", "", "alice").reason == "not_in_directory"


# --- leader: rebuild after each sync ----------------------------------------------------------------


@pytest.mark.asyncio
async def test_request_rebuild_then_leader_tick_builds_once(box) -> None:
    synced = _iso(NOW - timedelta(minutes=1))
    await dir_store.save_snapshot("global", InventorySnapshot(users=USERS, synced_at=synced))
    await dir_store.replace_groups("global", [_group("Finance", users=["u1"])], synced_at=synced)
    assert await mi.request_rebuild("global", synced_at=synced) is True
    built = await mi.leader_tick()
    assert built == [("global", 1)]
    assert await mi.leader_tick() == []   # same sync: nothing to build
    assert mi.current_generation("global") == 1


@pytest.mark.asyncio
async def test_leader_tick_is_a_no_op_off_the_leader(box, monkeypatch) -> None:
    synced = _iso(NOW)
    await dir_store.save_snapshot("global", InventorySnapshot(users=USERS, synced_at=synced))
    await mi.request_rebuild("global", synced_at=synced)
    monkeypatch.setattr(database_mod, "background_leader", False)
    assert await mi.leader_tick() == []


@pytest.mark.asyncio
async def test_poll_loop_sleeps_before_its_first_read(box, monkeypatch) -> None:
    """A worker started during a Redis outage must not spend the process-wide Redis breaker on the index
    (test_sidecar_starts_without_redis pins the outage answers): the start-up load is a redis_steps
    one-shot, deferred until Redis answers, and the loop waits before it reads."""
    calls: list[str] = []

    async def _refresh(tenant):
        calls.append(tenant)
        return False

    monkeypatch.setattr(mi, "refresh", _refresh)
    monkeypatch.setattr(mi, "POLL_SECONDS", 3600)
    monkeypatch.setattr(database_mod, "shutdown_event", None)  # an earlier lifespan teardown may have set it
    task = asyncio.ensure_future(mi._poll_loop())  # noqa: SLF001
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert calls == []


@pytest.mark.asyncio
async def test_load_at_start_reads_the_published_generation(box) -> None:
    await _publish(USERS, [_group("Finance", users=["u1"])])
    _as_new_worker()
    await mi.load_at_start()
    assert mi.current_generation("global") == 1


def test_lifespan_loads_the_index_as_a_redis_start_up_step() -> None:
    from sidecar.app import main as app_main

    assert 'redis_steps.run("member index load", member_index.load_at_start)' in inspect.getsource(app_main)


@pytest.mark.asyncio
async def test_request_rebuild_never_fails_the_sync_on_a_redis_error(box, monkeypatch) -> None:
    import redis.exceptions

    async def _boom(*_a, **_k):
        raise redis.exceptions.ResponseError("WRONGTYPE")

    monkeypatch.setattr(box["redis"], "hset", _boom)
    assert await mi.request_rebuild("global", synced_at=_iso(NOW)) is False
    monkeypatch.setattr(database_mod, "redis_client", None)
    assert await mi.request_rebuild("global", synced_at=_iso(NOW)) is False


def test_leader_task_and_worker_tasks_are_wired() -> None:
    from sidecar.app import main as app_main

    assert "member_index_build" in app_main._LEADER_BACKGROUND_TASK_NAMES
    leader_src = inspect.getsource(app_main._start_leader_background_workers)
    assert "member_index_leader_task()" in leader_src and 'name="member_index_build"' in leader_src
    life_src = inspect.getsource(app_main)
    assert "member_index.start_background_tasks()" in life_src
    assert "member_index.shutdown_background_tasks()" in life_src
