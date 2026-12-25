"""W11 slice 3, round 6 (W11-S3-POLICY-SILENT, P2): the directory sync policy never hides a database error.

* ``store.save_policy``: Mongo first. A Mongo write error, or no database, raises ``PolicyNotSaved``
  before the Redis copy or memory change. There is no Redis-only save.
* ``store.load_policy``: a Mongo error (or no database) is counted and logged, and raises
  ``PolicyUnreadable``, never the in-process copy or the default. Round 6b (CTO correction): nor the Redis
  copy (``test_w8_s3_round6b.py``). Mongo answering with no document: the Redis copy, then memory, then
  the default.
* The callers keep the last good state: GET and PUT answer 503 (``directory_policy_unreadable`` /
  ``directory_policy_not_saved``), a manual sync 503s, the periodic ticks skip (round 6b: with
  ``identity.sync_failed``), the status says ``policy: null, policy_unreadable: true``, and the callers
  outside ``directory_sync/`` fail closed.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from pathlib import Path

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY
from pymongo.errors import AutoReconnect, WriteError

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.auth import Identity
from sidecar.app.directory_sync import routes as dir_routes
from sidecar.app.directory_sync import service as dsvc
from sidecar.app.directory_sync import store as dir_store
from sidecar.app.directory_sync.models import InventoryRecord, InventorySnapshot, SyncPolicy
from sidecar.tests.fake_directory_policy import FakePolicyCollection
from sidecar.tests.test_audit_chain_verify_w2 import MemColl, MemMeta
from sidecar.tests.test_w8_s3_round2 import (  # noqa: F401  (``ad`` is the fixture)
    EXTERNAL,
    SALES,
    STAFF,
    VPN,
    _assert_nothing_written,
    _sync,
    ad,
)
from sidecar.tests.test_w8_s3_sync_dry_run import _RecordingCollection

POLICY_KEY = "swg:directory_sync:policy:global"
OLD = SyncPolicy(selected_ou_dns=[STAFF, SALES], include_users=True, include_computers=True, include_groups=False)
NEW = {"selected_ou_dns": [STAFF, EXTERNAL], "include_users": True, "include_computers": False,
       "include_groups": True, "selected_group_dns": [VPN]}
UNREADABLE = {"code": "directory_policy_unreadable",
              "message": "The directory sync settings could not be read from the database. "
                         "Check the database on Service status, then try again."}
NOT_SAVED = {"code": "directory_policy_not_saved",
             "message": "The directory sync settings could not be saved to the database, so nothing was changed. "
                        "Check the database on Service status, then try again."}
STORE_OPS = {"replace_groups", "list_groups", "load_snapshot", "load_policy", "save_policy",
             "load_keycloak_record", "save_keycloak_record"}  # round 6c: the Keycloak trigger record
STORE_KINDS = {"mongo_error", "mongo_absent", "fallback", "redis_copy_failed"}  # round 6b: redis_copy_failed
SKIP_ALERT = ("identity.sync_failed", {"active": True, "detail": "directory_policy_unreadable"})  # round 6b


def _store_errors(op: str, kind: str) -> float:
    return REGISTRY.get_sample_value("swg_directory_store_errors_total", {"op": op, "kind": kind}) or 0.0


class _KvRedis:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.sets: list[str] = []

    async def get(self, key):  # noqa: ANN001
        return self.kv.get(key)

    async def set(self, key, value, *_a, **_k):  # noqa: ANN001, ANN002, ANN003
        self.sets.append(key)
        self.kv[key] = value
        return True


@pytest.fixture
def pol(monkeypatch: pytest.MonkeyPatch):
    """The real policy store over an in-memory Mongo collection and Redis, all three holding ``OLD``."""
    dir_store.reset_memory_store()
    coll, redis = FakePolicyCollection({"global": OLD.to_dict()}), _KvRedis()
    redis.kv[POLICY_KEY] = json.dumps(OLD.to_dict())
    dir_store._memory_policy["global"] = OLD.to_dict()  # noqa: SLF001
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(database_mod, "authenticated_collection",
                        lambda name: coll if name == dir_store.POLICY_COLLECTION else None)
    yield {"coll": coll, "redis": redis}
    dir_store.reset_memory_store()


def _no_database(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda _name: None)


# --- save: never a save that did not reach Mongo -------------------------------------------------------------


@pytest.mark.asyncio
async def test_r6_save_a_mongo_write_error_raises_before_redis_or_memory_change(pol, caplog) -> None:
    pol["coll"].fail_update = WriteError("write failed", 2)
    before = _store_errors("save_policy", "mongo_error")
    with caplog.at_level(logging.WARNING, logger=dir_store.__name__), pytest.raises(dir_store.PolicyNotSaved):
        await dir_store.save_policy("global", SyncPolicy.from_dict(NEW))
    assert _store_errors("save_policy", "mongo_error") == before + 1
    assert "directory store save_policy: database error (WriteError" in caplog.text
    assert pol["redis"].sets == [] and json.loads(pol["redis"].kv[POLICY_KEY]) == OLD.to_dict()
    assert dir_store._memory_policy["global"] == OLD.to_dict()  # noqa: SLF001
    assert pol["coll"].docs["global"]["selected_ou_dns"] == [STAFF, SALES]


@pytest.mark.asyncio
async def test_r6_save_with_no_database_raises_and_never_saves_to_redis_only(pol, monkeypatch) -> None:
    _no_database(monkeypatch)
    before = _store_errors("save_policy", "mongo_absent")
    with pytest.raises(dir_store.PolicyNotSaved, match="no database"):
        await dir_store.save_policy("global", SyncPolicy.from_dict(NEW))
    assert _store_errors("save_policy", "mongo_absent") == before + 1
    assert pol["redis"].sets == [] and dir_store._memory_policy["global"] == OLD.to_dict()  # noqa: SLF001


@pytest.mark.asyncio
async def test_r6_save_reaches_mongo_then_the_copies(pol) -> None:
    saved = await dir_store.save_policy("global", SyncPolicy.from_dict(NEW))
    assert saved == SyncPolicy.from_dict(NEW)
    assert pol["coll"].docs["global"]["selected_group_dns"] == [VPN]
    assert pol["redis"].sets == [POLICY_KEY] and json.loads(pol["redis"].kv[POLICY_KEY]) == NEW
    assert dir_store._memory_policy["global"] == NEW  # noqa: SLF001


@pytest.mark.asyncio
async def test_r6_service_save_policy_surfaces_the_refusal(pol) -> None:
    """``service.save_policy`` has no route caller; it validates, then lets ``PolicyNotSaved`` through."""
    pol["coll"].fail_update = AutoReconnect("primary stepped down")
    with pytest.raises(dir_store.PolicyNotSaved):
        await dsvc.save_policy("global", SyncPolicy.from_dict(NEW))


# --- load: never the in-process copy or the default after a Mongo error -------------------------------------


@pytest.mark.asyncio
async def test_r6_load_a_mongo_error_with_no_redis_copy_raises_never_memory_or_default(pol) -> None:
    del pol["redis"].kv[POLICY_KEY]
    pol["coll"].fail_find = AutoReconnect("database not answering")
    assert dir_store._memory_policy["global"] == OLD.to_dict()  # noqa: SLF001  (a populated in-process copy)
    fallbacks = _store_errors("load_policy", "fallback")
    with pytest.raises(dir_store.PolicyUnreadable, match="database error AutoReconnect"):
        await dir_store.load_policy("global")
    assert _store_errors("load_policy", "fallback") == fallbacks
    dir_store.reset_memory_store()
    with pytest.raises(dir_store.PolicyUnreadable):                # nor the default, with no copy at all
        await dir_store.load_policy("global")


@pytest.mark.asyncio
async def test_r6_load_a_mongo_error_with_redis_down_raises(pol, monkeypatch) -> None:
    monkeypatch.setattr(database_mod, "redis_client", None)
    pol["coll"].fail_find = AutoReconnect("database not answering")
    with pytest.raises(dir_store.PolicyUnreadable):
        await dir_store.load_policy("global")


@pytest.mark.asyncio
async def test_r6_load_mongo_answering_with_no_document_is_a_fresh_box(pol) -> None:
    """Today's order stays for this case: the Redis copy, then the in-process copy, then the default."""
    pol["coll"].docs.clear()
    pol["redis"].kv[POLICY_KEY] = json.dumps(NEW)
    assert await dir_store.load_policy("global") == SyncPolicy.from_dict(NEW)
    del pol["redis"].kv[POLICY_KEY]
    assert await dir_store.load_policy("global") == OLD
    dir_store.reset_memory_store()
    errors = _store_errors("load_policy", "mongo_error")
    assert await dir_store.load_policy("global") == SyncPolicy()        # a fresh box: the default is right
    assert _store_errors("load_policy", "mongo_error") == errors


@pytest.mark.asyncio
async def test_r6_load_a_mongo_document_wins_over_the_copies(pol) -> None:
    pol["redis"].kv[POLICY_KEY] = json.dumps(NEW)
    assert await dir_store.load_policy("global") == OLD


def test_r6_store_error_labels_are_the_closed_set() -> None:
    src = Path(dir_store.__file__).read_text(encoding="utf-8")
    calls = re.findall(r'_store_error\("(\w+)", "(\w+)"', src)
    assert calls and {op for op, _ in calls} <= STORE_OPS and {kind for _, kind in calls} <= STORE_KINDS
    assert {("load_policy", "mongo_error"), ("load_policy", "mongo_absent"), ("load_policy", "fallback"),
            ("save_policy", "mongo_error"), ("save_policy", "mongo_absent")} <= set(calls)


# --- GET and PUT /admin/directory/sync-policy ---------------------------------------------------------------


@pytest.fixture
def api(pol, monkeypatch: pytest.MonkeyPatch):
    from sidecar.app.admin_identity import get_admin_identity

    trail, meta = MemColl(), MemMeta()
    monkeypatch.setattr(database_mod, "admin_audit_collection", trail)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", False)
    monkeypatch.setattr(database_mod, "background_leader", False)  # no checkpoint writer task in this test

    async def _bind():
        return {"connection_url": "ldap://dc01.corp.example:389", "bind_dn": "", "bind_password": "fixture-not-a-secret",
                "users_dn": STAFF, "use_start_tls": False}

    monkeypatch.setattr(dir_routes.service, "_load_federation_bind", _bind)
    app = FastAPI()
    app.include_router(dir_routes.router)
    app.dependency_overrides[get_admin_identity] = lambda: Identity(
        tenant_id="global", user_id="ana", claims={"roles": ["admin"]}, roles=["admin"])
    yield {**pol, "client": TestClient(app), "trail": trail}


def _states(trail: MemColl) -> list[str]:
    return [row["details"]["state"] for row in trail.rows if row["action"] == "directory_sync_policy.updated"]


def test_r6_get_an_unreadable_policy_is_503(api) -> None:
    del api["redis"].kv[POLICY_KEY]
    api["coll"].fail_find = AutoReconnect("database not answering")
    r = api["client"].get("/admin/directory/sync-policy")
    assert r.status_code == 503 and r.json()["detail"] == UNREADABLE


def test_r6_get_a_readable_policy_is_200(api) -> None:
    r = api["client"].get("/admin/directory/sync-policy")
    assert r.status_code == 200 and r.json() == OLD.to_dict()


def test_r6_put_a_refused_save_is_503_failed_never_completed_and_the_old_policy_reads_back(api) -> None:
    api["coll"].fail_update = WriteError("write failed", 2)
    r = api["client"].put("/admin/directory/sync-policy", json=NEW)
    assert r.status_code == 503 and r.json()["detail"] == NOT_SAVED
    assert _states(api["trail"]) == ["started", "failed"]
    assert api["trail"].rows[1]["details"]["error"] == "PolicyNotSaved"
    assert api["redis"].sets == [] and dir_store._memory_policy["global"] == OLD.to_dict()  # noqa: SLF001
    api["coll"].fail_update = None                                 # Mongo healthy again
    assert asyncio.run(dir_store.load_policy("global")) == OLD     # the old policy, not the refused one


def test_r6_put_with_no_database_is_503_and_nothing_goes_to_redis(api, monkeypatch) -> None:
    _no_database(monkeypatch)                                      # round 6b: ``before`` is unreadable (no copy read)
    r = api["client"].put("/admin/directory/sync-policy", json=NEW)
    assert r.status_code == 503 and r.json()["detail"] == UNREADABLE
    assert api["trail"].rows == []
    assert api["redis"].sets == [] and json.loads(api["redis"].kv[POLICY_KEY]) == OLD.to_dict()
    assert dir_store._memory_policy["global"] == OLD.to_dict()  # noqa: SLF001


def test_r6_put_with_an_unreadable_before_is_503_with_no_row_and_no_write(api) -> None:
    del api["redis"].kv[POLICY_KEY]
    api["coll"].fail_find = AutoReconnect("database not answering")
    r = api["client"].put("/admin/directory/sync-policy", json=NEW)
    assert r.status_code == 503 and r.json()["detail"] == UNREADABLE
    assert api["trail"].rows == []
    assert api["coll"].updates == [] and api["redis"].sets == []
    assert dir_store._memory_policy["global"] == OLD.to_dict()  # noqa: SLF001


def test_r6_put_a_good_save_is_still_started_then_completed(api) -> None:
    r = api["client"].put("/admin/directory/sync-policy", json=NEW)
    assert r.status_code == 200, r.text
    assert _states(api["trail"]) == ["started", "completed"]
    assert api["coll"].docs["global"]["selected_group_dns"] == [VPN]


# --- POST /admin/directory/sync -----------------------------------------------------------------------------


class _PolicyWillNotSave(_RecordingCollection):
    """Round 2's recording Mongo, except that the policy collection refuses every write."""

    async def update_one(self, *args, **kwargs):  # noqa: ANN002, ANN003
        if self.name == dir_store.POLICY_COLLECTION:
            raise WriteError("write failed", 2)
        return await super().update_one(*args, **kwargs)


class _PolicyWillNotRead(_RecordingCollection):
    async def find_one(self, *args, **kwargs):  # noqa: ANN002, ANN003
        if self.name == dir_store.POLICY_COLLECTION:
            raise AutoReconnect("database not answering")
        return await super().find_one(*args, **kwargs)


@pytest.mark.asyncio
@pytest.mark.parametrize("dry_run", [False, True], ids=["sync", "preview"])
async def test_r6_sync_an_unreadable_prior_policy_is_503_and_writes_nothing(ad, monkeypatch, dry_run) -> None:
    monkeypatch.setattr(database_mod, "authenticated_collection",
                        lambda name: _PolicyWillNotRead(name, ad["mongo_writes"], ad["groups_docs"]))
    with pytest.raises(HTTPException) as err:
        await _sync(dry_run=dry_run)
    assert err.value.status_code == 503 and err.value.detail == UNREADABLE
    _assert_nothing_written(ad)
    assert ad["published"] == []


# --- the periodic ticks skip --------------------------------------------------------------------------------


def _record_tick(ad, monkeypatch) -> dict[str, list]:  # noqa: ANN001
    calls: dict[str, list] = {"sync_now": [], "import": []}

    async def _sync_now(*a, **k):  # noqa: ANN002, ANN003
        calls["sync_now"].append(k)

    async def _import_live(*a, **k):  # noqa: ANN002, ANN003
        calls["import"].append(a)
        return [], []

    monkeypatch.setattr(dsvc, "sync_now", _sync_now)
    monkeypatch.setattr(dsvc, "_import_live", _import_live)
    monkeypatch.setattr(database_mod, "authenticated_collection",
                        lambda name: _PolicyWillNotRead(name, ad["mongo_writes"], ad["groups_docs"]))
    return calls


@pytest.mark.asyncio
async def test_r6_reconcile_skips_the_tick_on_an_unreadable_policy(ad, monkeypatch, caplog) -> None:
    monkeypatch.setattr(config_mod, "DIRECTORY_AUTO_SYNC", True)
    calls = _record_tick(ad, monkeypatch)
    errors = _store_errors("load_policy", "mongo_error")
    with caplog.at_level(logging.WARNING, logger=dsvc.logger.name):
        assert await dsvc.reconcile_periodic() is None
    assert calls == {"sync_now": [], "import": []}
    assert _store_errors("load_policy", "mongo_error") == errors + 1
    assert "directory reconcile skipped: directory sync policy not readable" in caplog.text
    _assert_nothing_written(ad)
    assert ad["published"] == [SKIP_ALERT]                  # round 6b: the skip is raised


@pytest.mark.asyncio
@pytest.mark.parametrize("via", ["reconcile", "direct"])
async def test_r6_drift_check_skips_the_tick_on_an_unreadable_policy(ad, monkeypatch, caplog, via) -> None:
    monkeypatch.setattr(config_mod, "DIRECTORY_AUTO_SYNC", False)
    calls = _record_tick(ad, monkeypatch)
    with caplog.at_level(logging.WARNING, logger=dsvc.logger.name):
        out = await (dsvc.reconcile_periodic() if via == "reconcile" else dsvc.check_drift_periodic())
    assert out is None
    assert calls == {"sync_now": [], "import": []}
    assert "directory drift check skipped: directory sync policy not readable" in caplog.text
    _assert_nothing_written(ad)                         # no drift saved
    assert ad["published"] == [SKIP_ALERT]              # no drift notification; round 6b: the skip is raised


# --- the status ---------------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r6_status_never_shows_the_default_policy(ad, monkeypatch) -> None:
    monkeypatch.setattr(database_mod, "authenticated_collection",
                        lambda name: _PolicyWillNotRead(name, ad["mongo_writes"], ad["groups_docs"]))
    out = await dsvc.status_extras("global")
    assert out["policy"] is None and out["policy_unreadable"] is True
    assert out["snapshot_synced_at"] == "2026-12-23T00:00:00Z"   # the rest of the status still answers
    dir_store._memory_policy.clear()  # noqa: SLF001             # nor the default when there is no copy
    out = await dsvc.status_extras("global")
    assert out["policy"] is None and out["policy_unreadable"] is True


@pytest.mark.asyncio
async def test_r6_status_with_a_readable_policy(ad) -> None:
    out = await dsvc.status_extras("global")
    assert out["policy"] == SyncPolicy.from_dict(ad["memory_before"][0]["global"]).to_dict()
    assert out["policy_unreadable"] is False


# --- callers outside directory_sync/ fail closed ------------------------------------------------------------


def _snapshot_with_computers(*, ous: list[str]) -> InventorySnapshot:
    return InventorySnapshot(
        computers=[InventoryRecord(object_guid="c-1", kind="computer", name="PC-1", ou_dn=STAFF, last_seen="t",
                                   dns_hostname="pc-1.corp.example")],
        synced_at="2026-12-23T00:00:00Z", selected_ou_dns=ous)


@pytest.fixture
def unreadable(pol, monkeypatch: pytest.MonkeyPatch):
    """The policy is unreadable (Mongo failing, no Redis copy, a populated in-process copy)."""
    del pol["redis"].kv[POLICY_KEY]
    pol["coll"].fail_find = AutoReconnect("database not answering")
    return pol


def _serve_snapshot(monkeypatch, snap: InventorySnapshot) -> None:  # noqa: ANN001
    async def _load_snapshot(_t):  # noqa: ANN001
        return snap

    monkeypatch.setattr(dir_store, "load_snapshot", _load_snapshot)


@pytest.mark.asyncio
async def test_r6_directory_computers_unreadable_policy_is_503_never_the_default_label(unreadable, monkeypatch) -> None:
    from sidecar.app import admin_directory_computers as adc

    _serve_snapshot(monkeypatch, _snapshot_with_computers(ous=[]))        # a snapshot without its OUs
    with pytest.raises(HTTPException) as err:
        await adc._snapshot_computers(tenant="global")
    assert err.value.status_code == 503 and err.value.detail == UNREADABLE


@pytest.mark.asyncio
async def test_r6_directory_computers_reads_the_policy_only_without_snapshot_ous(unreadable, monkeypatch) -> None:
    from sidecar.app import admin_directory_computers as adc

    _serve_snapshot(monkeypatch, _snapshot_with_computers(ous=[STAFF]))
    query, last_sync = await adc._snapshot_computers(tenant="global")
    assert query.computers_dn == STAFF and [r["name"] for r in query.rows] == ["PC-1"]
    assert unreadable["coll"].finds == 0


@pytest.mark.asyncio
async def test_r6_rollout_fails_closed_on_an_unreadable_policy(unreadable, monkeypatch) -> None:
    from sidecar.app import admin_directory_computers as adc
    from sidecar.app.pilot import rollout

    live: list[str] = []

    async def _live(**_k):  # noqa: ANN003
        live.append("ldap")
        raise AssertionError("no live read instead of the saved import")

    monkeypatch.setattr(adc, "_fetch_ldap_computers", _live)
    _serve_snapshot(monkeypatch, _snapshot_with_computers(ous=[]))
    out = await rollout.load_directory_computers(tenant_id="global")
    assert (out["ok"], out["error"], out["computers"]) == (False, "directory_policy_unreadable", [])
    assert live == []
    _serve_snapshot(monkeypatch, _snapshot_with_computers(ous=[STAFF]))   # the policy is not needed here
    out = await rollout.load_directory_computers(tenant_id="global")
    assert out["ok"] is True and out["source"] == "snapshot" and out["computers"][0]["ou"] == STAFF


@pytest.mark.asyncio
async def test_r6_ai_pack_group_exceptions_are_unavailable_on_an_unreadable_policy(unreadable, monkeypatch) -> None:
    """``groups_available`` catches every exception as "no group exceptions". Pinned: the in-process copy
    says groups are on and mirrored, yet an unreadable policy gives False and the route refuses the group."""
    from sidecar.app.ai_pack import admin_routes as ai_routes
    from sidecar.app.ai_pack import policy_store

    dir_store._memory_policy["global"] = {**OLD.to_dict(), "include_groups": True}  # noqa: SLF001

    async def _three(_t):  # noqa: ANN001
        return 3

    monkeypatch.setattr(dir_store, "groups_count", _three)
    assert await policy_store.groups_available() is False
    with pytest.raises(HTTPException) as err:
        await ai_routes._check_group("g-it")
    assert err.value.status_code == 409 and err.value.detail["code"] == "groups_unavailable"
