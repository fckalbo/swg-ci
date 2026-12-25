"""Stored AI policy persistence: atomic revision, audit, version key, route, backup."""

from __future__ import annotations

import asyncio
import copy
import gzip
import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from fastapi import FastAPI
from pydantic import ValidationError
from pymongo.errors import DuplicateKeyError

from sidecar.app import auth as auth_mod
from sidecar.app import admin_audit_chain
from sidecar.app import backup_api as backup_mod
from sidecar.app import config, database
from sidecar.app.ai_pack import gate, internal_routes, policy_store
from sidecar.app.ai_pack.policy_model import ExceptionRule, StoredPolicy
from sidecar.app.ai_pack.policy_store import (
    CHANGED_AT_KEY,
    VERSION_KEY,
    StaleRevision,
    StoreUnreadable,
    build_policy,
    current_policy,
    export_for_backup,
    load_stored,
    restore_from_backup,
    save_stored,
)


class PolicyColl:
    def __init__(self):
        self.doc = None

    async def find_one(self, flt):
        d = self.doc
        return copy.deepcopy(d) if d is not None and d["_id"] == flt["_id"] else None

    async def find_one_and_replace(self, flt, repl, upsert=False, return_document=None):
        d = self.doc
        match = d is not None and all(d.get(k) == v for k, v in flt.items())
        if not match:
            if upsert and d is not None:
                raise DuplicateKeyError("dup")
            if not (upsert and d is None and flt.get("revision") == 0):
                return None
        self.doc = copy.deepcopy(repl)
        return copy.deepcopy(repl)


class AuditColl:
    def __init__(self):
        self.rows = []

    async def insert_one(self, doc):
        self.rows.append(dict(doc))
        return type("R", (), {"inserted_id": 1})()

    async def update_one(self, *a, **k):
        return type("R", (), {"modified_count": 1})()

    def find(self, q=None):
        rows = self.rows

        class _C:
            def sort(self, *a):
                return self

            def limit(self, n):
                return self

            async def __aiter__(self):
                for r in rows:
                    yield r

        return _C()


class Meta:
    def __init__(self):
        self.n = 0

    async def find_one_and_update(self, flt, upd, **kw):
        self.n += upd["$inc"]["last_seq"]
        return {"last_seq": self.n, "head_hash": None}

    async def update_one(self, *a, **k):
        return type("R", (), {"modified_count": 1})()


class Redis:
    """GET/SET plus WATCH/MULTI like the real one: a watched key written by anyone before EXEC fails it."""

    def __init__(self):
        self.kv = {}
        self.writes: dict[str, int] = {}
        self.before_exec = None             # a test's hook: runs once, between WATCH and EXEC

    async def set(self, k, v, **kw):
        self.kv[k] = v
        self.writes[k] = self.writes.get(k, 0) + 1

    async def get(self, k):
        return self.kv.get(k)

    def pipeline(self, transaction=True):
        return _Pipe(self)


class _Pipe:
    def __init__(self, r):
        self.r, self.watched, self.queue = r, {}, []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        self.watched, self.queue = {}, []
        return False

    async def watch(self, *keys):
        self.watched = {k: self.r.writes.get(k, 0) for k in keys}

    async def get(self, k):
        return self.r.kv.get(k)

    def multi(self):
        self.queue = []

    def set(self, k, v, **kw):
        self.queue.append((k, v))

    async def execute(self):
        from redis.exceptions import WatchError

        hook, self.r.before_exec = self.r.before_exec, None
        if hook is not None:
            await hook()
        if any(self.r.writes.get(k, 0) != n for k, n in self.watched.items()):
            raise WatchError("watched key changed")
        for k, v in self.queue:
            await self.r.set(k, v)


@pytest.fixture
def stores(monkeypatch):
    coll, audit, redis = PolicyColl(), AuditColl(), Redis()
    monkeypatch.setattr(database, "authenticated_collection", lambda name: coll if name == "ai_guard_policy" else None)
    monkeypatch.setattr(database, "admin_audit_collection", audit)
    monkeypatch.setattr(database, "admin_audit_meta_collection", Meta())
    monkeypatch.setattr(database, "redis_client", redis)
    policy_store._cache = None
    yield type("S", (), {"coll": coll, "audit": audit, "redis": redis})
    policy_store._cache = None


async def test_save_bumps_revision_audits_and_writes_the_version_key(stores):
    out = await save_stored(StoredPolicy(apps={"poe": {"mode": "allow"}}), expected_revision=0, user_id="a",
                            action="app.update", details={"app": "poe"})
    assert out.revision == 1 and (await load_stored()).revision == 1
    assert [r["action"] for r in stores.audit.rows] == ["ai_guard.app.update"]
    assert stores.audit.rows[0]["details"] == {"app": "poe"}
    assert stores.redis.kv[VERSION_KEY] == build_policy(stored=out)["version"]
    assert CHANGED_AT_KEY in stores.redis.kv


async def test_an_older_revision_never_puts_its_version_back(stores):
    """m1: a worker whose build read the store before a save must not republish the older version."""
    from sidecar.app.ai_pack.policy_store import REVISION_KEY, _publish_version

    await _publish_version("v2aaaaaaaaaa", 2)
    await _publish_version("v1aaaaaaaaaa", 1)
    assert (stores.redis.kv[VERSION_KEY], stores.redis.kv[REVISION_KEY]) == ("v2aaaaaaaaaa", "2")
    await _publish_version("v3aaaaaaaaaa", 2)            # same revision, new build (a group or an expiry changed it)
    assert stores.redis.kv[VERSION_KEY] == "v3aaaaaaaaaa"
    del stores.redis.kv[REVISION_KEY]                    # the revision mark expired (a fresh database starts at 0)
    await _publish_version("v0aaaaaaaaaa", 0)
    assert stores.redis.kv[VERSION_KEY] == "v0aaaaaaaaaa"


async def test_a_publish_racing_a_newer_one_loses_at_exec(stores):
    """The GET-then-SET race: the older worker read the key, then the newer worker published before its EXEC."""
    from sidecar.app.ai_pack.policy_store import _publish_version

    await _publish_version("v1aaaaaaaaaa", 1)

    async def newer_worker():
        await _publish_version("v2aaaaaaaaaa", 2)

    stores.redis.before_exec = newer_worker
    await _publish_version("v1bbbbbbbbbb", 1)            # same revision as the key it read: it would have written
    assert stores.redis.kv[VERSION_KEY] == "v2aaaaaaaaaa"


async def test_an_audit_failure_saves_nothing(stores, monkeypatch):
    """Row 4: the audit row is written first. When it cannot be written nothing is saved, so the route's
    "nothing was changed" (503) is true, and no change is ever left unaudited."""
    async def boom(*a, **k):
        raise RuntimeError("audit chain down")

    monkeypatch.setattr(policy_store, "write_audit_entry", boom)
    with pytest.raises(RuntimeError):
        await save_stored(StoredPolicy(apps={"poe": {"mode": "allow"}}), expected_revision=0, user_id="a",
                          action="app.update", details={"app": "poe"})
    assert (await load_stored()).revision == 0 and VERSION_KEY not in stores.redis.kv


async def test_save_on_an_old_revision_is_refused(stores):
    await save_stored(StoredPolicy(apps={"poe": {"mode": "allow"}}), expected_revision=0, user_id="a", action="app.update", details={})
    with pytest.raises(StaleRevision):
        await save_stored(StoredPolicy(apps={"poe": {"mode": "block"}}), expected_revision=0, user_id="b", action="app.update", details={})
    assert (await load_stored()).apps["poe"].mode == "allow"
    assert len(stores.audit.rows) == 1
    with pytest.raises(StaleRevision):
        await save_stored(StoredPolicy(), expected_revision=7, user_id="b", action="app.update", details={})


async def test_current_policy_is_cached_then_dropped_by_save(stores):
    first = await current_policy()
    assert first["version"] == build_policy()["version"]
    stores.coll.doc = {"_id": "singleton", **StoredPolicy(revision=1, apps={"poe": {"mode": "block"}}).model_dump(mode="json")}
    assert (await current_policy())["version"] == first["version"]  # cached
    await save_stored(StoredPolicy(apps={"poe": {"mode": "allow"}}), expected_revision=1, user_id="a", action="app.update", details={})
    assert (await current_policy())["version"] != first["version"]


async def test_unreadable_store_is_never_answered_as_defaults(monkeypatch, stores):
    # Plan 5 fix round 1: 503 whether or not anything is cached (replaces the fallback-when-cold rule).
    monkeypatch.setattr(database, "authenticated_collection", lambda name: None)
    with pytest.raises(StoreUnreadable):
        await current_policy()
    policy_store._cache = (0.0, {"version": "old"})
    with pytest.raises(StoreUnreadable):
        await current_policy()


async def test_a_hanging_read_times_out_as_unreadable(monkeypatch, stores):
    class Hang:
        async def find_one(self, flt):
            await asyncio.sleep(30)

    monkeypatch.setattr(database, "authenticated_collection", lambda name: Hang())
    monkeypatch.setattr(policy_store, "READ_TIMEOUT_S", 0.05)
    with pytest.raises(StoreUnreadable):
        await current_policy()


async def test_absent_document_is_the_defaults(stores):
    assert (await current_policy())["version"] == build_policy()["version"]


async def test_mutating_the_result_does_not_touch_the_cache(stores):
    a = await current_policy()
    a["apps"].clear()
    a["version"] = "x"
    b = await current_policy()
    assert b["apps"] and b["version"] == build_policy()["version"]


@pytest.mark.parametrize("kind,subject", [("user", "CORP\\"), ("user", "   "), ("pc", "  ")])
def test_empty_folded_subjects_are_refused(kind, subject):
    with pytest.raises(ValidationError):
        ExceptionRule(id="ex_0a1b2c3d", kind=kind, subject=subject, reasons=["classification"],
                      expires_at=9.0, why="w", created_at=1.0, created_by="a")


def test_build_policy_drops_empty_names_defensively():
    ex = ExceptionRule.model_construct(id="ex_0a1b2c3d", kind="user", subject="CORP\\", reasons=["classification"],
                                       expires_at=9.0, why="w", created_at=1.0, created_by="a")
    gx = ExceptionRule.model_construct(id="ex_0a1b2c3e", kind="group", subject="IT", reasons=["classification"],
                                       expires_at=9.0, why="w", created_at=1.0, created_by="a")
    out = build_policy(stored=StoredPolicy.model_construct(exceptions=[ex, gx], apps={}, actions={}, keywords=[]),
                       group_logins={"IT": ["", "A.B"]}, now=1.0)["exceptions"]
    assert [e["users"] for e in out] == [["a.b"]]


async def test_get_policy_serves_the_stored_settings(monkeypatch, stores):
    monkeypatch.setattr(config, "AI_GUARD_INTERNAL_TOKEN", "t" * 40)
    monkeypatch.setattr(gate, "ai_guard_available", lambda: True)
    await save_stored(StoredPolicy(apps={"poe": {"mode": "block"}}), expected_revision=0, user_id="a", action="app.update", details={})
    app = FastAPI()
    app.include_router(internal_routes.router)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        r = await c.get("/internal/ai-guard/policy", headers={"X-SWG-Internal-Token": "t" * 40})
    assert r.status_code == 200
    assert {a["id"]: a for a in r.json()["apps"]}["poe"]["mode"] == "block"
    assert internal_routes.build_policy is policy_store.build_policy


async def test_backup_round_trip_keeps_the_ai_policy(monkeypatch, stores, tmp_path: Path):
    await save_stored(StoredPolicy(apps={"poe": {"mode": "block"}}), expected_revision=0, user_id="a", action="app.update", details={})
    captured = {}
    monkeypatch.setattr(config, "BACKUP_DIRECTORY", str(tmp_path))
    monkeypatch.setattr(
        backup_mod,
        "_collect_redis_policies",
        AsyncMock(
            return_value={
                "tenant_id": "global",
                "whitelist": [],
                "blocklist": [],
                "overrides": {},
                "active_wildcards": [],
                "active_wildcard_bases": [],
                "wildcard_meta": {},
            }
        ),
    )
    monkeypatch.setattr(admin_audit_chain, "record_admin_change", AsyncMock(return_value={"seq": 1}))

    def fake_write(path, payload):
        captured.update(payload)
        return 1, 1  # (compressed bytes, inflated bytes)

    monkeypatch.setattr(backup_mod, "write_gzip_json_backup_sized", fake_write)
    monkeypatch.setattr(database, "backups_meta_collection", MagicMock(insert_one=AsyncMock()))
    sa = auth_mod.Identity(tenant_id="global", user_id="sa", claims={}, roles=["superadmin"])
    await backup_mod.create_backup(principal=sa)
    assert captured["ai_guard_policy"]["apps"]["poe"]["mode"] == "block"

    # someone changes it, then the backup is restored
    await save_stored(StoredPolicy(apps={"poe": {"mode": "allow"}}), expected_revision=1, user_id="b", action="app.update", details={})
    await restore_from_backup(captured["ai_guard_policy"], user_id="sa")
    now = await load_stored()
    assert now.apps["poe"].mode == "block" and now.revision == 3
    assert export_for_backup(now)["apps"]["poe"]["mode"] == "block"
    assert stores.audit.rows[-1]["action"] == "ai_guard.backup.restore"


# ---- Plan 5 Task 6: groups

def _dir(monkeypatch, groups, users, include_groups=True):
    from sidecar.app.directory_sync import models
    from sidecar.app.directory_sync import store as dstore

    async def load_policy(t):
        return models.SyncPolicy(include_groups=include_groups)

    async def list_groups(t, *, members, include_deleted=False, limit=500):  # W11 round 5: members is required
        return groups

    async def groups_count(t):
        return len(groups)

    async def load_snapshot(t):
        return models.InventorySnapshot(users=users, synced_at="t")

    for n, f in (("load_policy", load_policy), ("list_groups", list_groups), ("groups_count", groups_count),
                 ("load_snapshot", load_snapshot)):
        monkeypatch.setattr(dstore, n, f)
    return models


async def test_group_logins_are_the_members_casefolded_and_a_truncated_group_raises(monkeypatch):
    from sidecar.app.directory_sync.models import DirectoryGroupRecord, InventoryRecord
    groups = [DirectoryGroupRecord(object_guid="g1", sid="s", dn="d", cn="IT", member_user_guids=["u2", "u1", "gone"]),
              DirectoryGroupRecord(object_guid="g2", sid="s", dn="d", cn="Big", member_user_guids=["u1"], truncated=True)]
    users = [InventoryRecord("u1", "user", "K.Amrani", "ou", "t"), InventoryRecord("u2", "user", "S.Benali", "ou", "t"),
             InventoryRecord("c1", "computer", "PC-1", "ou", "t")]
    _dir(monkeypatch, groups, users)
    assert await policy_store.group_logins(["g1"]) == {"g1": ["k.amrani", "s.benali"]}
    with pytest.raises(policy_store.GroupTruncated):
        await policy_store.group_logins(["g1", "g2"])
    assert await policy_store.group_logins(["nope"]) == {}


async def test_groups_available_needs_the_setting_and_synced_groups(monkeypatch):
    from sidecar.app.directory_sync.models import DirectoryGroupRecord
    g = [DirectoryGroupRecord(object_guid="g1", sid="s", dn="d", cn="IT")]
    _dir(monkeypatch, g, [])
    assert await policy_store.groups_available() is True
    _dir(monkeypatch, g, [], include_groups=False)
    assert await policy_store.groups_available() is False
    _dir(monkeypatch, [], [])
    assert await policy_store.groups_available() is False


async def test_current_policy_leaves_out_a_group_that_is_now_truncated_or_gone(monkeypatch, stores):
    from sidecar.app.directory_sync.models import DirectoryGroupRecord, InventoryRecord
    ok = DirectoryGroupRecord(object_guid="g-ok", sid="s", dn="d", cn="IT", member_user_guids=["u1"])
    big = DirectoryGroupRecord(object_guid="g-big", sid="s", dn="d", cn="Big", member_user_guids=["u1"], truncated=True)
    _dir(monkeypatch, [ok, big], [InventoryRecord("u1", "user", "K.Amrani", "ou", "t")])
    exs = [ExceptionRule(id=f"ex_0000000{i}", kind="group", subject=g, reasons=["classification"],
                         expires_at=time.time() + 3600, why="w", created_at=1.0, created_by="a")
           for i, g in enumerate(("g-ok", "g-big", "g-gone"))]
    await save_stored(StoredPolicy(exceptions=exs), expected_revision=0, user_id="a", action="t", details={})
    policy_store._cache = None
    out = (await current_policy())["exceptions"]
    assert [(e["id"], e["users"]) for e in out] == [("ex_00000000", ["k.amrani"])]      # fail closed: no login, no exception


async def test_a_directory_that_cannot_be_read_gives_no_group_exceptions(monkeypatch, stores):
    from sidecar.app.directory_sync import store as dstore

    async def boom(*a, **k):
        raise ConnectionError("down")

    monkeypatch.setattr(dstore, "list_groups", boom)
    monkeypatch.setattr(dstore, "load_snapshot", boom)
    ex = ExceptionRule(id="ex_0a1b2c3d", kind="group", subject="g1", reasons=["classification"],
                       expires_at=time.time() + 3600, why="w", created_at=1.0, created_by="a")
    await save_stored(StoredPolicy(exceptions=[ex]), expected_revision=0, user_id="a", action="t", details={})
    policy_store._cache = None
    assert (await current_policy())["exceptions"] == []


async def test_group_logins_leave_out_disabled_users(monkeypatch):
    from sidecar.app.directory_sync.models import DirectoryGroupRecord, InventoryRecord
    g = [DirectoryGroupRecord(object_guid="g1", sid="s", dn="d", cn="IT", member_user_guids=["u1", "u2"])]
    users = [InventoryRecord("u1", "user", "K.Amrani", "ou", "t"),
             InventoryRecord("u2", "user", "S.Benali", "ou", "t", disabled=True)]
    _dir(monkeypatch, g, users)
    assert await policy_store.group_logins(["g1"]) == {"g1": ["k.amrani"]}


# ---- Task 6 fix round 1: group expansion is bounded and never stops a policy from being served

def _group_ex(i, guid, **kw):
    return ExceptionRule(id=f"ex_0000000{i}", kind=kw.pop("kind", "group"), subject=guid, reasons=["classification"],
                         expires_at=time.time() + 3600, why="w", created_at=1.0, created_by="a")


async def test_a_slow_directory_still_serves_the_policy_without_group_exceptions(monkeypatch, stores, caplog):
    from sidecar.app.directory_sync import store as dstore

    async def hang(*a, **k):
        await asyncio.sleep(30)

    pc = _group_ex(1, "PC-IT-01", kind="pc")
    await save_stored(StoredPolicy(exceptions=[_group_ex(0, "g1"), pc]), expected_revision=0, user_id="a", action="t", details={})
    monkeypatch.setattr(dstore, "list_groups", hang)
    monkeypatch.setattr(policy_store, "READ_TIMEOUT_S", 0.3)
    policy_store._cache = None
    t0 = time.monotonic()
    with caplog.at_level("WARNING"):
        out = (await current_policy())["exceptions"]
    assert time.monotonic() - t0 < 0.6
    assert [e["id"] for e in out] == ["ex_00000001"] and out[0]["pcs"] == ["pc-it-01"]       # the PC exception stays
    assert "1 group exception" in caplog.text and "g1" not in caplog.text
    assert policy_store.dropped_groups() == {"g1": "directory_unreadable"}


async def test_a_deleted_exception_leaves_the_next_build_even_while_the_directory_hangs(monkeypatch, stores):
    from sidecar.app.directory_sync import store as dstore
    from sidecar.app.directory_sync.models import DirectoryGroupRecord, InventoryRecord
    g = DirectoryGroupRecord(object_guid="g1", sid="s", dn="d", cn="IT", member_user_guids=["u1"])
    _dir(monkeypatch, [g], [InventoryRecord("u1", "user", "K.Amrani", "ou", "t")])
    first = await save_stored(StoredPolicy(exceptions=[_group_ex(0, "g1")]), expected_revision=0, user_id="a",
                              action="t", details={})
    assert [e["users"] for e in (await current_policy())["exceptions"]] == [["k.amrani"]]

    async def hang(*a, **k):
        await asyncio.sleep(30)

    monkeypatch.setattr(dstore, "list_groups", hang)
    monkeypatch.setattr(dstore, "load_snapshot", hang)
    await save_stored(StoredPolicy(exceptions=[]), expected_revision=first.revision, user_id="a", action="t", details={})
    policy_store._cache = None
    t0 = time.monotonic()
    assert (await current_policy())["exceptions"] == [] and time.monotonic() - t0 < 0.5


async def test_each_dropped_group_has_its_reason(monkeypatch, stores):
    from sidecar.app.directory_sync.models import DirectoryGroupRecord, InventoryRecord
    gs = [DirectoryGroupRecord(object_guid="g-big", sid="s", dn="d", cn="B", member_user_guids=["u1"], truncated=True),
          DirectoryGroupRecord(object_guid="g-empty", sid="s", dn="d", cn="E", member_user_guids=["nobody"])]
    _dir(monkeypatch, gs, [InventoryRecord("u1", "user", "K.Amrani", "ou", "t")])
    exs = [_group_ex(i, g) for i, g in enumerate(("g-big", "g-empty", "g-gone"))]
    await save_stored(StoredPolicy(exceptions=exs), expected_revision=0, user_id="a", action="t", details={})
    policy_store._cache = None
    assert (await current_policy())["exceptions"] == []
    assert policy_store.dropped_groups() == {"g-big": "group_truncated", "g-empty": "group_empty", "g-gone": "group_gone"}
