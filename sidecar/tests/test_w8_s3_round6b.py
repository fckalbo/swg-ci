"""W11 slice 3, round 6b (W11-S3-POLICY-SILENT, CTO rulings of 25 Dec): the policy first, no copy after an error.

1. ``sync_now`` (option 1): a changed policy is saved first, as its own guarded change on PUT's path, after
   every refusal that comes before a write; then the snapshot. ``directory_policy_not_saved`` always means
   nothing changed (PUT's text). A snapshot that fails after that is ``directory_snapshot_not_saved`` with
   ``settings_saved``. The round-6 pair (a new snapshot beside the old policy) no longer happens.
2. ``load_policy`` (CORRECTION): a Mongo error, or no collection, raises ``PolicyUnreadable`` without reading
   the Redis copy. Mongo with no document still reads it (a box upgraded from the old Redis-only save). The
   copy write never fails a save Mongo took: it is counted (``redis_copy_failed``) and logged.
3. A periodic tick skipped on an unreadable policy raises ``identity.sync_failed`` (detail
   ``directory_policy_unreadable``, the existing inbox text); the next good sync or drift tick clears it.
"""

from __future__ import annotations

import copy
import json
import logging
import re
import time
from pathlib import Path

import pytest
import redis.exceptions
from fastapi import HTTPException
from pymongo.errors import AutoReconnect, WriteError

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import redis_call
from sidecar.app.auth import Identity
from sidecar.app.directory_sync import service as dsvc
from sidecar.app.directory_sync import store as dir_store
from sidecar.app.directory_sync.models import InventoryRecord, InventorySnapshot, SyncPolicy
from sidecar.app.identity import member_index as mi
from sidecar.tests.test_w8_s3_round2 import (  # noqa: F401  (``ad`` is the fixture)
    ADMIN,
    BIND_DN,
    CONTRACTORS,
    EXTERNAL,
    STAFF,
    VPN,
    _assert_nothing_written,
    _memory,
    _sync,
    ad,
)
from sidecar.tests.test_w8_s3_round3 import _add_person
from sidecar.tests.test_w8_s3_round6 import (  # noqa: F401  (``pol`` and ``api`` are fixtures)
    NEW,
    NOT_SAVED,
    OLD,
    POLICY_KEY,
    SKIP_ALERT,
    STORE_KINDS,
    _KvRedis,
    _PolicyWillNotRead,
    _PolicyWillNotSave,
    _states,
    _store_errors,
    api,
    pol,
)
from sidecar.tests.test_w8_s3_sync_dry_run import _RecordingCollection

RECONCILER = Identity(tenant_id="global", user_id="directory-reconciler", claims={})
PICKED = SyncPolicy(selected_ou_dns=[STAFF], include_users=True, include_computers=True, include_groups=True,
                    selected_group_dns=[VPN])  # what ``_sync()`` asks for: the saved policy plus VPN-Users
OLD_SNAPSHOT_AT = "2026-12-23T00:00:00Z"
SNAPSHOT_NOT_SAVED = {
    "code": "directory_snapshot_not_saved", "settings_saved": False,
    "message": "Could not save the directory import, so the previous import stays in use. "
               "Check the database on Service status, then run the sync again."}
SNAPSHOT_NOT_SAVED_SETTINGS_SAVED = {
    "code": "directory_snapshot_not_saved", "settings_saved": True,
    "message": "The directory sync settings were saved, but this import was not, so the previous import stays "
               "in use. Check the database on Service status, then run the sync again."}


class _SnapshotWillNotSave(_RecordingCollection):
    """Round 2's recording Mongo, except that the snapshot collection refuses every write."""

    async def update_one(self, *args, **kwargs):  # noqa: ANN002, ANN003
        if self.name == dir_store.SNAPSHOT_COLLECTION:
            raise WriteError("write failed", 2)
        return await super().update_one(*args, **kwargs)


def _mongo(ad, monkeypatch, kind=_RecordingCollection) -> None:  # noqa: ANN001
    monkeypatch.setattr(database_mod, "authenticated_collection",
                        lambda name: kind(name, ad["mongo_writes"], ad["groups_docs"]))


def _trail(ad) -> list[tuple[str, str]]:  # noqa: ANN001
    return [(r["action"], r["details"]["state"]) for r in ad["trail"].rows]


def _old_snapshot_stays() -> None:
    assert InventorySnapshot.from_dict(dir_store._memory_snapshot["global"]).synced_at == OLD_SNAPSHOT_AT  # noqa: SLF001


# --- 1. sync_now: the policy first, as its own guarded change -----------------------------------------------


@pytest.mark.asyncio
async def test_r6b_sync_a_refused_policy_save_changes_nothing(ad, monkeypatch) -> None:
    """The policy is the first write. Mongo refuses it: the row is ``failed``, ``identity.sync_failed`` is raised,
    and nothing else is written. The snapshot is the old one."""
    _mongo(ad, monkeypatch, _PolicyWillNotSave)
    errors = _store_errors("save_policy", "mongo_error")
    with pytest.raises(HTTPException) as err:
        await _sync()                                    # the body picks VPN-Users: a policy change
    assert err.value.status_code == 503 and err.value.detail == NOT_SAVED   # PUT's text: nothing was changed
    assert _store_errors("save_policy", "mongo_error") == errors + 1
    rows = [(r["action"], r["details"]["state"], r["details"].get("error")) for r in ad["trail"].rows]
    assert rows == [("directory_sync_policy.updated", "started", None),
                    ("directory_sync_policy.updated", "failed", "PolicyNotSaved")]
    assert ad["published"] == [("identity.sync_failed",
                                {"active": True, "detail": "directory sync policy not saved: WriteError"})]
    assert ad["mongo_writes"] == [] and ad["redis"].writes == []
    assert _memory() == ad["memory_before"]              # policy, snapshot, drift, groups
    _old_snapshot_stays()
    assert ad["groups_docs"] == [] and ad["audit"] == []
    assert mi.current_generation("global") == 7 and ad["compiled"] == 0 and ad["keycloak"] == 0


@pytest.mark.asyncio
async def test_r6b_sync_a_snapshot_failure_after_the_policy_save_says_the_settings_were_saved(ad, monkeypatch) -> None:
    _mongo(ad, monkeypatch, _SnapshotWillNotSave)
    with pytest.raises(HTTPException) as err:
        await _sync()
    assert err.value.status_code == 503 and err.value.detail == SNAPSHOT_NOT_SAVED_SETTINGS_SAVED
    # The policy: the new one, its row ``completed`` (true now), in Mongo (the only write) and its copies.
    assert _trail(ad) == [("directory_sync_policy.updated", "started"), ("directory_sync_policy.updated", "completed")]
    assert ad["trail"].rows[0]["details"]["group_dns_added"] == [VPN]
    assert [w[0] for w in ad["mongo_writes"]] == [dir_store.POLICY_COLLECTION]
    assert [w[1][0] for w in ad["redis"].writes] == [POLICY_KEY]
    assert await dir_store.load_policy("global") == PICKED
    # The snapshot, drift and groups: the old ones. Nothing after the snapshot ran.
    _policy, *rest = _memory()
    assert rest == list(ad["memory_before"][1:])
    _old_snapshot_stays()
    assert [(e, f.get("active")) for e, f in ad["published"]] == [("identity.sync_failed", True)]
    assert ad["groups_docs"] == [] and ad["audit"] == []
    assert mi.current_generation("global") == 7 and ad["compiled"] == 0 and ad["keycloak"] == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["same-policy", "auto"])
async def test_r6b_sync_a_snapshot_failure_with_no_policy_change_says_the_settings_were_not_saved(
        ad, monkeypatch, how) -> None:
    _mongo(ad, monkeypatch, _SnapshotWillNotSave)
    with pytest.raises(HTTPException) as err:
        await (dsvc.sync_now(RECONCILER, auto=True) if how == "auto" else _sync(selected_group_dns=[]))
    assert err.value.status_code == 503 and err.value.detail == SNAPSHOT_NOT_SAVED
    assert ad["trail"].rows == [] and ad["mongo_writes"] == [] and ad["redis"].writes == []
    assert _memory() == ad["memory_before"]


@pytest.mark.asyncio
async def test_r6b_sync_a_changed_policy_is_saved_before_the_snapshot(ad) -> None:
    await _sync()
    names = [w[0] for w in ad["mongo_writes"]]
    assert names.index(dir_store.POLICY_COLLECTION) < names.index(dir_store.SNAPSHOT_COLLECTION)
    assert names.count(dir_store.POLICY_COLLECTION) == 1
    assert _trail(ad) == [("directory_sync_policy.updated", "started"), ("directory_sync_policy.updated", "completed")]


async def _ldap_down(*_a, **_k):  # noqa: ANN002, ANN003
    raise OSError("dc01.corp.example: connection refused")


async def _quiet(*_a, **_k) -> None:  # noqa: ANN002, ANN003
    return None


def _unmeasured(*_a, **_k):  # noqa: ANN002, ANN003
    raise RuntimeError("bson not available")


def _snapshot_holds_people_ad_removed(n: int) -> None:
    snap = InventorySnapshot.from_dict(dir_store._memory_snapshot["global"])  # noqa: SLF001
    snap.users += [InventoryRecord(object_guid=f"u-gone{i}", kind="user", name=f"gone{i}", ou_dn=STAFF,
                                   last_seen="t", samaccountname=f"gone{i}") for i in range(n)]
    dir_store._memory_snapshot["global"] = snap.to_dict()  # noqa: SLF001


REFUSALS = {"no-ou": 422, "bind-dn-as-ou": 422, "ou-missing": 409, "read-incomplete": 502, "ldap-down": 502,
            "mass-removal-hold": 409, "over-envelope": 507, "size-unmeasured": 503, "dry-run": None}


@pytest.mark.asyncio
@pytest.mark.parametrize("refusal", list(REFUSALS))
async def test_r6b_sync_a_refusal_before_the_first_write_never_saves_the_policy(ad, monkeypatch, refusal) -> None:
    """Each refusal that comes before a write, with a body that changes the policy (the hold is the auto path's,
    which never saves one). A preview never writes."""
    kw: dict = {}
    if refusal == "no-ou":
        kw["selected_ou_dns"] = []
    elif refusal == "bind-dn-as-ou":
        kw["selected_ou_dns"] = [BIND_DN]                # 422 validation
    elif refusal == "ou-missing":
        ad["dir"].refuse["users"] = ("noSuchObject", 1)
    elif refusal == "read-incomplete":
        ad["dir"].refuse["users"] = ("busy", 1)
    elif refusal == "ldap-down":
        monkeypatch.setattr(dsvc, "_import_live", _ldap_down)
    elif refusal == "mass-removal-hold":
        _snapshot_holds_people_ad_removed(7)
    elif refusal == "over-envelope":
        monkeypatch.setattr(mi, "_publish", _quiet)
        monkeypatch.setattr(mi, "ENVELOPE_BYTES", 300)
    elif refusal == "size-unmeasured":
        monkeypatch.setattr(dsvc, "snapshot_bytes", _unmeasured)
    elif refusal == "dry-run":
        kw["dry_run"] = True
    run = dsvc.sync_now(RECONCILER, auto=True) if refusal == "mass-removal-hold" else _sync(**kw)
    if REFUSALS[refusal] is None:
        await run
    else:
        with pytest.raises(HTTPException) as err:
            await run
        assert err.value.status_code == REFUSALS[refusal], err.value.detail
    if refusal == "mass-removal-hold":
        assert ("identity.sync_held", True) in [(e, f.get("active")) for e, f in ad["published"]]
    if refusal == "size-unmeasured":
        assert err.value.detail == SNAPSHOT_NOT_SAVED
    assert ad["mongo_writes"] == []                      # no policy, nor anything else
    assert POLICY_KEY not in [w[1][0] for w in ad["redis"].writes if w[1]]
    assert dir_store._memory_policy == ad["memory_before"][0]  # noqa: SLF001
    assert ad["trail"].rows == []


# --- 1. the pair no longer happens --------------------------------------------------------------------------


def _clockless(value):  # noqa: ANN001, ANN202
    """A tick's outcome without its clock (``last_sync``, ``*synced_at``)."""
    if isinstance(value, dict):
        return {k: _clockless(v) for k, v in value.items() if k != "last_sync" and not k.endswith("synced_at")}
    if isinstance(value, (list, tuple)):
        return [_clockless(v) for v in value]
    return value


async def _tick(ad, monkeypatch, mode: str) -> dict:  # noqa: ANN001
    monkeypatch.setattr(config_mod, "DIRECTORY_AUTO_SYNC", mode != "drift-only")
    _mongo(ad, monkeypatch)                              # the database takes writes again
    ad["published"].clear()
    out = await dsvc.reconcile_periodic()
    snap = InventorySnapshot.from_dict(dir_store._memory_snapshot["global"])  # noqa: SLF001
    return _clockless({
        "result": out.to_dict() if out is not None else None,
        "published": ad["published"],
        "policy": (await dir_store.load_policy("global")).to_dict(),
        "snapshot": sorted(u.object_guid for u in snap.users),
        "drift_saved": dir_store._memory_drift.get("global"),  # noqa: SLF001
    })


def _back_to_the_start(ad, start: tuple, index) -> None:  # noqa: ANN001
    policy, snapshot, drift, groups = copy.deepcopy(start)
    dir_store.reset_memory_store()
    dir_store._memory_policy.update(policy)  # noqa: SLF001
    dir_store._memory_snapshot.update(snapshot)  # noqa: SLF001
    dir_store._memory_drift.update(drift)  # noqa: SLF001
    dir_store._memory_groups.update(groups)  # noqa: SLF001
    for key in ("groups_docs", "mongo_writes", "published", "audit"):
        ad[key].clear()
    ad["redis"].writes.clear()
    mi.reset_for_tests()
    mi._cache["global"] = index  # noqa: SLF001


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["auto", "drift-only", "auto-large"])
@pytest.mark.parametrize("failure", ["snapshot", "policy"])
async def test_r6b_the_pair_no_longer_happens(ad, monkeypatch, failure, mode) -> None:
    """Round 6's scratch pair, as a test. A sync whose snapshot is refused leaves the box as a PUT of the same
    policy would; one whose policy is refused leaves it as it was. The next tick (auto; drift-only; auto with a
    pick large enough to trip the mass-removal hold) is the same as on that box: no removals AD never made, no
    false drift alert, no hold."""
    if mode == "auto-large":
        for i in range(8):
            _add_person(ad, f"u-ext{i}", f"ext{i}", EXTERNAL, into=CONTRACTORS)
    start, index = copy.deepcopy(_memory()), mi._cache["global"]  # noqa: SLF001
    if failure == "snapshot":
        await dsvc.update_policy(None, ADMIN, PICKED, bind_dn=BIND_DN)  # the reference: PUT the same policy
    reference = await _tick(ad, monkeypatch, mode)                     # (or, for "policy", do nothing)
    _back_to_the_start(ad, start, index)
    _mongo(ad, monkeypatch, _SnapshotWillNotSave if failure == "snapshot" else _PolicyWillNotSave)
    with pytest.raises(HTTPException) as err:
        await _sync()
    assert err.value.status_code == 503
    after = await _tick(ad, monkeypatch, mode)
    assert after == reference
    assert after["policy"] == (PICKED if failure == "snapshot" else SyncPolicy.from_dict(start[0]["global"])).to_dict()
    result = after["result"]
    assert result is not None                            # the tick ran: neither held nor skipped
    drift = result.get("drift", result)
    assert drift["removed"] == 0 and drift["removed_users"] == 0
    assert ("identity.sync_held", True) not in [(e, f.get("active")) for e, f in after["published"]]
    assert not [f for e, f in after["published"] if e == "identity.directory_drift" and f["removed"]]


# --- 2. load_policy: no copy after a Mongo error; the copy write never fails a save --------------------------


class _CountingRedis(_KvRedis):
    def __init__(self) -> None:
        super().__init__()
        self.gets: list[str] = []

    async def get(self, key):  # noqa: ANN001
        self.gets.append(key)
        return await super().get(key)


@pytest.fixture
def copy_present(pol, monkeypatch: pytest.MonkeyPatch):
    """``pol`` (Mongo and memory hold ``OLD``), with a Redis that records its reads and holds ``NEW``."""
    copy_redis = _CountingRedis()
    copy_redis.kv[POLICY_KEY] = json.dumps(NEW)
    monkeypatch.setattr(database_mod, "redis_client", copy_redis)
    return {**pol, "redis": copy_redis}


@pytest.mark.asyncio
async def test_r6b_load_mongo_with_no_document_answers_from_the_redis_copy_and_counts_the_fallback(
        copy_present, caplog) -> None:
    """CTO addendum, pinned: the upgrade case (a box whose policy is only in the old Redis-only copy)."""
    copy_present["coll"].docs.clear()                    # Mongo answers, with no document
    fallbacks = _store_errors("load_policy", "fallback")
    with caplog.at_level(logging.WARNING, logger=dir_store.__name__):
        assert await dir_store.load_policy("global") == SyncPolicy.from_dict(NEW)
    assert _store_errors("load_policy", "fallback") == fallbacks + 1
    assert copy_present["redis"].gets == [POLICY_KEY]
    assert "directory sync policy for global read from the redis copy (not in the database)" in caplog.text


@pytest.mark.asyncio
async def test_r6b_load_a_mongo_error_never_reads_the_redis_copy(copy_present, caplog) -> None:
    """CTO addendum, pinned: a Mongo error with a copy present raises, and the copy is never read."""
    copy_present["coll"].fail_find = AutoReconnect("database not answering")
    errors, fallbacks = _store_errors("load_policy", "mongo_error"), _store_errors("load_policy", "fallback")
    with caplog.at_level(logging.WARNING, logger=dir_store.__name__), \
            pytest.raises(dir_store.PolicyUnreadable, match="database error AutoReconnect"):
        await dir_store.load_policy("global")
    assert copy_present["redis"].gets == []
    assert _store_errors("load_policy", "mongo_error") == errors + 1
    assert _store_errors("load_policy", "fallback") == fallbacks
    assert "directory store load_policy: database error (AutoReconnect" in caplog.text
    assert dir_store._memory_policy["global"] == OLD.to_dict()  # noqa: SLF001  (there, and not used)


@pytest.mark.asyncio
async def test_r6b_load_with_no_collection_never_reads_the_redis_copy(copy_present, monkeypatch) -> None:
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda _name: None)
    absent, fallbacks = _store_errors("load_policy", "mongo_absent"), _store_errors("load_policy", "fallback")
    with pytest.raises(dir_store.PolicyUnreadable, match="no database"):
        await dir_store.load_policy("global")
    assert copy_present["redis"].gets == []
    assert _store_errors("load_policy", "mongo_absent") == absent + 1
    assert _store_errors("load_policy", "fallback") == fallbacks


@pytest.fixture
def breaker(monkeypatch: pytest.MonkeyPatch):
    """The process-wide Redis breaker, put back after the test (a raised ConnectionError counts a failure)."""
    cb = redis_call.circuit_breaker
    for name in ("state", "failure_count", "last_failure_time", "open_until"):
        monkeypatch.setattr(cb, name, getattr(cb, name))
    return cb


async def _copy_refused(*_a, **_k):  # noqa: ANN002, ANN003
    raise redis.exceptions.ConnectionError("Error 111 connecting to redis-master:6379. Connection refused.")


def _copy_write_fails(copy_redis, cb, monkeypatch, how: str) -> None:  # noqa: ANN001
    if how == "raises":                                  # a connection error while the breaker is still closed
        monkeypatch.setattr(copy_redis, "set", _copy_refused)
    else:                                                # the breaker is open: ``redis_call_or_none`` gives None
        monkeypatch.setattr(cb, "state", cb.OPEN)
        monkeypatch.setattr(cb, "open_until", time.monotonic() + 600)


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["raises", "breaker-open"])
async def test_r6b_save_a_redis_copy_write_that_fails_never_fails_a_save_mongo_took(
        pol, breaker, monkeypatch, caplog, how) -> None:
    _copy_write_fails(pol["redis"], breaker, monkeypatch, how)
    failed = _store_errors("save_policy", "redis_copy_failed")
    with caplog.at_level(logging.WARNING, logger=dir_store.__name__):
        saved = await dir_store.save_policy("global", SyncPolicy.from_dict(NEW))
    assert saved == SyncPolicy.from_dict(NEW)
    assert pol["coll"].docs["global"]["selected_group_dns"] == [VPN]               # Mongo took it
    assert _store_errors("save_policy", "redis_copy_failed") == failed + 1
    assert "directory sync policy for global is saved in the database; its Redis copy was not written" in caplog.text
    assert pol["redis"].sets == [] and json.loads(pol["redis"].kv[POLICY_KEY]) == OLD.to_dict()
    assert dir_store._memory_policy["global"] == NEW  # noqa: SLF001
    assert await dir_store.load_policy("global") == SyncPolicy.from_dict(NEW)     # Mongo answers


@pytest.mark.parametrize("how", ["raises", "breaker-open"])
def test_r6b_put_answers_200_and_completed_when_the_redis_copy_write_fails(api, breaker, monkeypatch, how) -> None:
    _copy_write_fails(api["redis"], breaker, monkeypatch, how)
    failed = _store_errors("save_policy", "redis_copy_failed")
    r = api["client"].put("/admin/directory/sync-policy", json=NEW)
    assert r.status_code == 200, r.text
    assert _states(api["trail"]) == ["started", "completed"]
    assert api["coll"].docs["global"]["selected_group_dns"] == [VPN]
    assert _store_errors("save_policy", "redis_copy_failed") == failed + 1


def test_r6b_redis_copy_failed_is_in_the_closed_kind_set() -> None:
    calls = set(re.findall(r'_store_error\("(\w+)", "(\w+)"', Path(dir_store.__file__).read_text(encoding="utf-8")))
    assert ("save_policy", "redis_copy_failed") in calls
    assert {kind for _op, kind in calls} <= STORE_KINDS


# --- 3. a skipped tick raises identity.sync_failed; the next good tick clears it ----------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("auto", [True, False], ids=["auto-sync", "drift-only"])
async def test_r6b_a_skipped_tick_raises_sync_failed_once_and_the_next_good_tick_clears_it(
        ad, monkeypatch, auto) -> None:
    monkeypatch.setattr(config_mod, "DIRECTORY_AUTO_SYNC", auto)
    _mongo(ad, monkeypatch, _PolicyWillNotRead)
    assert await dsvc.reconcile_periodic() is None
    assert ad["published"] == [SKIP_ALERT]               # once, with that detail
    _assert_nothing_written(ad)
    ad["published"].clear()
    _mongo(ad, monkeypatch)                              # the database answers again
    assert await dsvc.reconcile_periodic() is not None   # a good sync (auto) or drift tick
    cleared = [f for e, f in ad["published"] if e == "identity.sync_failed"]
    assert cleared == [{"active": False, "detail": "sync_ok"}]


@pytest.mark.asyncio
@pytest.mark.parametrize("job", ["reconcile", "drift"])
async def test_r6b_a_skip_alert_that_cannot_be_published_still_skips_the_tick(ad, monkeypatch, caplog, job) -> None:
    tried: list = []

    async def _down(event_id, **fields):  # noqa: ANN001, ANN003
        tried.append((event_id, fields))
        raise RuntimeError("notification store down")

    monkeypatch.setattr(dsvc, "_publish", _down)
    monkeypatch.setattr(config_mod, "DIRECTORY_AUTO_SYNC", job == "reconcile")
    _mongo(ad, monkeypatch, _PolicyWillNotRead)
    with caplog.at_level(logging.WARNING, logger=dsvc.logger.name):
        out = await (dsvc.reconcile_periodic() if job == "reconcile" else dsvc.check_drift_periodic())
    assert out is None
    assert tried == [SKIP_ALERT]
    assert "directory periodic failure notification failed" in caplog.text
    _assert_nothing_written(ad)
