"""W7 AS-2: Endpoint activity retention (SC-T14, founder D14) and the desired-state cache (CTO ruling §9 (d)).

Retention: a store row ``endpoint_activity`` in Settings > Retention (never the traffic ``activity`` id),
default 30, range 7–90, superadmin only, one trail row. The ``occurred_at_box`` TTL moves with
``collMod`` at save and at every start; the save answer says how many rows are older. The desired state
carries the value clamped to 7–90.

Cache: TTL 60 s, keyed by the switch document revision and the directory sync generation, dropped on
every switch write; an unreadable entry or key reads off for that PC, never stale-on.
"""

from __future__ import annotations

import asyncio
import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app import audit_chain
from sidecar.app.auth import Identity
from sidecar.app.directory_sync import store as dstore
from sidecar.app.endpoint_activity import cache
from sidecar.app.pilot import desired_state as ds
from sidecar.tests import activity_test_fakes as F


@pytest.fixture
def env(monkeypatch, tmp_path):
    e = F.make_env(monkeypatch, tmp_path)
    yield e
    cache.clear()


def _block(device: str = "dev-1") -> dict:
    return asyncio.run(ds.build_desired_state(F.TENANT, device))["activity"]


def _client(roles: list[str] | None = None, *, api_token: bool = False) -> TestClient:
    from sidecar.app import retention_settings
    from sidecar.app.admin_identity import get_admin_identity

    claims = {"api_token_id": "tok-1"} if api_token else {}
    principal = Identity(tenant_id=F.TENANT, user_id="token:tok-1" if api_token else "root.admin", claims=claims,
                         roles=roles or ["superadmin"])
    app = FastAPI()
    app.include_router(retention_settings.router)
    app.dependency_overrides[get_admin_identity] = lambda: principal
    return TestClient(app)


def _store_row(body: dict) -> dict:
    return {s["id"]: s for s in body["stores"]}["endpoint_activity"]


def _seed_rows(env, ages_days: list[float]) -> None:
    env.colls["endpoint_activity"].docs = [F.activity_row(days_ago=d) for d in ages_days]


def _with_ttl(env, days: int) -> None:
    env.colls["endpoint_activity"].indexes.append(
        {"name": "occurred_at_box_1_ttl", "key": {"occurred_at_box": 1}, "expireAfterSeconds": days * 86400}
    )


# ---------------------------------------------------------------- SC-T14 retention


def test_store_row_is_its_own_id_with_default_30() -> None:
    from sidecar.app import retention_settings as rs

    ids = [row[0] for row in rs._STORES]
    assert "endpoint_activity" in ids and ids.count("activity") == 1
    assert rs.install_days("endpoint_activity") == 30
    assert rs.install_days("activity") != "endpoint_activity"


def test_get_lists_the_endpoint_activity_row_with_the_index_value(env) -> None:
    _with_ttl(env, 30)
    with _client(["admin"]) as c:
        resp = c.get("/admin/settings/retention")
    assert resp.status_code == 200, resp.text
    row = _store_row(resp.json())
    assert row["label"] == "Endpoint activity" and row["days"] == 30 and row["in_force_days"] == 30


def test_sc_t14_save_moves_the_ttl_with_collmod_and_says_how_many_rows_are_older(env) -> None:
    _with_ttl(env, 30)
    _seed_rows(env, [1, 5, 10, 20, 29])
    with _client() as c:
        resp = c.put("/admin/settings/retention", json={"endpoint_activity": 7})
    assert resp.status_code == 200, resp.text
    acts = env.colls["endpoint_activity"]
    assert acts.ttl_days() == 7
    assert "command" in acts.calls  # collMod, not a drop and rebuild
    row = _store_row(resp.json())
    assert row["days"] == 7 and row["in_force_days"] == 7 and row["rows_older"] == 3
    assert "3 older rows" in row["status"]
    assert json.loads(env.redis.kv["swg:retention_settings"])["endpoint_activity"] == 7
    (trail,) = [r for r in env.rows.rows if r["action"] == "endpoint_activity.retention"]
    assert trail["details"]["days"] == 7 and trail["details"]["previous_days"] == 30
    assert trail["details"]["rows_older"] == 3
    rep = asyncio.run(audit_chain.verify_chain_report(env.rows, meta_coll=env.meta))
    assert rep["ok"] is True


def test_sc_t14_start_moves_the_ttl_to_the_saved_value(env) -> None:
    from sidecar.app import retention_settings

    _with_ttl(env, 30)
    F.save_retention(env, 45)
    asyncio.run(retention_settings.apply_retention_overlay_at_start())
    assert env.colls["endpoint_activity"].ttl_days() == 45


def test_sc_t14_start_with_no_index_creates_it_at_the_saved_value(env) -> None:
    from sidecar.app import retention_settings

    F.save_retention(env, 14)
    asyncio.run(retention_settings.apply_retention_overlay_at_start())
    assert env.colls["endpoint_activity"].ttl_days() == 14


@pytest.mark.parametrize("days", [6, 91, 0, 3650])
def test_save_outside_7_to_90_is_422(env, days) -> None:
    with _client() as c:
        resp = c.put("/admin/settings/retention", json={"endpoint_activity": days})
    assert resp.status_code == 422, resp.text
    assert "swg:retention_settings" not in env.redis.kv


@pytest.mark.parametrize("roles,api_token", [(["admin"], False), (["superadmin"], True)])
def test_save_is_superadmin_in_a_console_session_only(env, roles, api_token) -> None:
    _with_ttl(env, 30)
    with _client(roles, api_token=api_token) as c:
        resp = c.put("/admin/settings/retention", json={"endpoint_activity": 14, "activity": 45})
    assert resp.status_code == 403, resp.text
    assert "swg:retention_settings" not in env.redis.kv  # nothing saved, not even the other store
    assert env.colls["endpoint_activity"].ttl_days() == 30
    assert env.rows.rows == []


def test_admin_still_saves_the_other_stores(env) -> None:
    with _client(["admin"]) as c:
        resp = c.put("/admin/settings/retention", json={"activity": 45})
    assert resp.status_code == 200, resp.text


# Review P3 (AS-2), CTO ruling: never a trail row for an unsaved change, never an untrailed saved change.
# The row is kept on the box before the save, written to the trail after it (or left late), and cancelled
# when the save fails. With neither the trail nor the late-row file, nothing is saved.

from sidecar.app import admin_audit_chain as _aac  # noqa: E402

_REAL_APPEND = _aac.append_admin_audit_entry
_RETENTION = "endpoint_activity.retention"


def _trail_down(monkeypatch) -> None:
    async def _down(*_a, **_k):
        raise RuntimeError("trail down")

    monkeypatch.setattr("sidecar.app.admin_audit_chain.append_admin_audit_entry", _down)


def _trail_back(monkeypatch) -> None:
    monkeypatch.setattr("sidecar.app.admin_audit_chain.append_admin_audit_entry", _REAL_APPEND)


def _late_file_down(monkeypatch, tmp_path) -> None:
    from sidecar.app import config

    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x")
    monkeypatch.setattr(config, "BACKUP_DIRECTORY", str(blocker))


def _save_fails(monkeypatch) -> None:
    from sidecar.app import retention_settings

    async def _no_save(_data):
        raise RuntimeError("redis write failed")

    monkeypatch.setattr(retention_settings, "_save_overlay", _no_save)


def _late():
    from sidecar.app.endpoint_activity import trail

    return trail


def _retention_rows(env) -> list[dict]:
    return [r for r in env.rows.rows if r["action"] == _RETENTION]


_BODIES = [
    pytest.param({"endpoint_activity": 7}, id="endpoint_activity"),
    pytest.param({"endpoint_activity": 7, "activity": 45, "logs": 60, "evidence": 20}, id="with_other_stores"),
]


@pytest.mark.parametrize("body", _BODIES)
def test_the_trail_row_is_written_after_the_overlay_save(env, monkeypatch, body) -> None:
    from sidecar.app import retention_settings

    order: list[str] = []
    real_save = retention_settings._save_overlay

    async def _save(data):
        order.append("save")
        await real_save(data)

    async def _append(*a, **k):
        order.append("trail:" + k["action"])
        return await _REAL_APPEND(*a, **k)

    monkeypatch.setattr(retention_settings, "_save_overlay", _save)
    monkeypatch.setattr("sidecar.app.admin_audit_chain.append_admin_audit_entry", _append)
    _with_ttl(env, 30)
    with _client() as c:
        resp = c.put("/admin/settings/retention", json=body)
    assert resp.status_code == 200, resp.text
    assert order == ["save", "trail:" + _RETENTION]
    assert json.loads(env.redis.kv["swg:retention_settings"]) == body
    (row,) = _retention_rows(env)
    assert row["details"]["days"] == 7 and "recorded_late" not in row["details"]  # on time, not late
    assert _late().pending_count() == 0
    rep = asyncio.run(audit_chain.verify_chain_report(env.rows, meta_coll=env.meta))
    assert rep["ok"] is True


@pytest.mark.parametrize("body", _BODIES)
def test_a_failed_save_leaves_no_trail_row_and_no_late_row(env, monkeypatch, body) -> None:
    _with_ttl(env, 30)
    _save_fails(monkeypatch)
    with _client() as c:
        resp = c.put("/admin/settings/retention", json=body)
    assert resp.status_code == 503, resp.text
    assert "swg:retention_settings" not in env.redis.kv
    assert env.colls["endpoint_activity"].ttl_days() == 30
    assert env.rows.rows == []
    assert _late().pending_count() == 0  # the kept row was cancelled: never written later
    assert asyncio.run(_late().flush()) == 0 and env.rows.rows == []


@pytest.mark.parametrize("body", _BODIES)
def test_a_failed_save_with_the_trail_down_leaves_no_late_row(env, monkeypatch, body) -> None:
    _save_fails(monkeypatch)
    _trail_down(monkeypatch)
    with _client() as c:
        assert c.put("/admin/settings/retention", json=body).status_code == 503
    assert _late().pending_count() == 0
    _trail_back(monkeypatch)
    assert asyncio.run(_late().flush()) == 0 and env.rows.rows == []


@pytest.mark.parametrize("body", _BODIES)
def test_save_with_the_trail_down_is_saved_and_its_row_is_written_late(env, monkeypatch, body) -> None:
    _with_ttl(env, 30)
    _trail_down(monkeypatch)
    with _client() as c:
        resp = c.put("/admin/settings/retention", json=body)
    assert resp.status_code == 200, resp.text
    assert json.loads(env.redis.kv["swg:retention_settings"]) == body  # every store of the PUT is saved
    assert env.colls["endpoint_activity"].ttl_days() == 7
    assert env.rows.rows == [] and _late().pending_count() == 1
    _trail_back(monkeypatch)
    assert asyncio.run(_late().flush()) == 1
    (row,) = _retention_rows(env)
    assert row["details"]["days"] == 7 and row["details"]["previous_days"] == 30
    assert row["details"]["recorded_late"] is True and row["details"]["changed_at"]
    assert _late().pending_count() == 0
    assert asyncio.run(_late().flush()) == 0 and len(_retention_rows(env)) == 1  # one row, once
    rep = asyncio.run(audit_chain.verify_chain_report(env.rows, meta_coll=env.meta))
    assert rep["ok"] is True


def test_the_late_retention_row_is_flushed_by_the_retry_loop(env, monkeypatch) -> None:
    from sidecar.app.endpoint_activity import off_paths

    monkeypatch.setattr(off_paths, "RETRY_SECONDS", 0.01)
    monkeypatch.setattr(off_paths, "_retry_task", None)
    _trail_down(monkeypatch)

    async def _scenario() -> None:
        from httpx import ASGITransport, AsyncClient

        app = _client().app
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
            resp = await c.put("/admin/settings/retention", json={"endpoint_activity": 14})
        assert resp.status_code == 200, resp.text
        task = off_paths._retry_task
        assert task is not None and not task.done(), "no retry armed for the late row"
        _trail_back(monkeypatch)
        await asyncio.wait_for(task, 5)

    asyncio.run(_scenario())
    (row,) = _retention_rows(env)
    assert row["details"]["days"] == 14 and row["details"]["recorded_late"] is True
    assert _late().pending_count() == 0


@pytest.mark.parametrize("body", _BODIES)
def test_save_with_the_trail_and_the_late_file_down_changes_nothing(env, monkeypatch, tmp_path, body) -> None:
    _with_ttl(env, 30)
    _trail_down(monkeypatch)
    _late_file_down(monkeypatch, tmp_path)
    with _client() as c:
        resp = c.put("/admin/settings/retention", json=body)
    assert resp.status_code == 503, resp.text
    assert "swg:retention_settings" not in env.redis.kv  # not even the other stores of the PUT
    assert env.colls["endpoint_activity"].ttl_days() == 30
    assert env.rows.rows == []


def test_save_with_only_the_late_file_down_changes_nothing(env, monkeypatch, tmp_path) -> None:
    """No row can be kept before the save, and a row written after it may be lost: refused (fail closed)."""
    _with_ttl(env, 30)
    _late_file_down(monkeypatch, tmp_path)
    with _client() as c:
        resp = c.put("/admin/settings/retention", json={"endpoint_activity": 7, "activity": 45})
    assert resp.status_code == 503, resp.text
    assert "swg:retention_settings" not in env.redis.kv
    assert env.colls["endpoint_activity"].ttl_days() == 30
    assert env.rows.rows == []


@pytest.mark.parametrize("saved,sent", [(6, 7), (7, 7), (90, 90), (91, 90), (45, 45)])
def test_desired_state_carries_the_saved_retention_clamped_to_7_90(env, saved, sent) -> None:
    F.save_retention(env, saved)
    block = _block()
    assert block["on"] is True
    rd = F.CONTRACT["desired_state"]["retention_days"]
    assert block["retention_days"] == sent
    assert rd["min"] <= block["retention_days"] <= rd["max"]


def test_desired_state_reads_off_when_the_saved_retention_cannot_be_read(env) -> None:
    env.redis.kv["swg:retention_settings"] = "{not json"
    assert _block() == F.OFF


def test_ingest_drops_by_the_clamped_retention(env) -> None:
    from datetime import datetime, timedelta, timezone

    F.save_retention(env, 3)  # below the range: read as 7
    now = datetime.now(timezone.utc)
    with F.client() as c:
        F.post(c, F.batch([F.event(occurred=now - timedelta(days=5)), F.event(occurred=now - timedelta(days=8))]))
    assert len(env.colls["endpoint_activity"].docs) == 1


class _HungIndexes:
    """A Mongo collection whose index list (``hang="list"``) or ``collMod`` (``hang="collmod"``) never answers."""

    name = "endpoint_activity"

    def __init__(self, hang: str) -> None:
        self.hang = hang
        self.database = type("Db", (), {"command": self._command})()

    async def _command(self, *_a, **_k):
        await asyncio.Event().wait()

    def list_indexes(self):
        async def _gen():
            if self.hang == "list":
                await asyncio.Event().wait()
            yield {"name": "occurred_at_box_1_ttl", "key": {"occurred_at_box": 1}, "expireAfterSeconds": 30 * 86400}

        return _gen()


_BUDGET_S = 0.05  # the store's write budget, made short for the test
_GUARD_S = 3.0  # without a timeout the call would hang: the test fails here instead


@pytest.fixture
def hung(monkeypatch):
    from sidecar.app import database
    from sidecar.app.endpoint_activity import store

    def _install(hang: str) -> None:
        monkeypatch.setattr(database, "authenticated_collection", lambda _name: _HungIndexes(hang))

    monkeypatch.setattr(store, "_WRITE_TIMEOUT_S", _BUDGET_S)
    return store, _install


@pytest.mark.parametrize("hang", ["list", "collmod"])
def test_apply_ttl_times_out_within_the_write_budget_as_store_unavailable(hung, hang) -> None:
    """Review P3 (AS-2): a stuck index list or collMod no longer hangs the retention save or the start."""
    import time

    store, install = hung
    install(hang)

    async def _call() -> float:
        t0 = time.monotonic()
        with pytest.raises(store.StoreUnavailable):
            await asyncio.wait_for(store.apply_ttl(7), _GUARD_S)
        return time.monotonic() - t0

    assert asyncio.run(_call()) < 1.0


def test_ttl_days_in_force_times_out_within_the_write_budget_as_unreadable(hung) -> None:
    """The reader never raises (the row says "could not be read"): a timeout is that same unknown."""
    import time

    store, install = hung
    install("list")

    async def _call() -> tuple[object, float]:
        t0 = time.monotonic()
        held = await asyncio.wait_for(store.ttl_days_in_force(), _GUARD_S)
        return held, time.monotonic() - t0

    held, took = asyncio.run(_call())
    assert held is None and took < 1.0


# ---------------------------------------------------------------- the desired-state cache


def _full_directory_reads(env) -> int:
    return env.colls[dstore.SNAPSHOT_COLLECTION].calls.count("find_one")


def test_cache_ttl_is_60_seconds() -> None:
    assert cache.TTL_SECONDS == 60


def test_cache_reads_the_directory_once_for_many_pcs(env) -> None:
    for dev in ("dev-1", "dev-2", "dev-1", "dev-2"):
        assert _block(dev)["on"] is True
    assert _full_directory_reads(env) == 1
    # The generation is read on every call, with a one-field projection.
    assert env.colls[dstore.SNAPSHOT_COLLECTION].calls.count("find_one_projected") == 4


def test_cache_expires_after_60_seconds(env, monkeypatch) -> None:
    clock = {"t": 1000.0}
    monkeypatch.setattr(cache, "_now", lambda: clock["t"])
    _block()
    clock["t"] += 59
    _block()
    assert _full_directory_reads(env) == 1
    clock["t"] += 2
    _block()
    assert _full_directory_reads(env) == 2


def test_stale_on_never_a_switch_turned_off_elsewhere_is_off_at_once(env) -> None:
    """Another sidecar turns the group off: no write listener runs here, the fresh read says off."""
    assert _block()["on"] is True
    env.colls["endpoint_switches"].docs[0]["activity"]["groups"][F.GROUP_SID]["on"] = False
    assert _block() == F.OFF
    env.colls["endpoint_switches"].docs = [F.switch_doc(box_on=False)]
    assert _block() == F.OFF


def test_a_switch_write_invalidates_the_entry_and_moves_the_revision(env) -> None:
    from sidecar.app import endpoint_switches

    _block()
    assert cache._entries
    rev = env.colls["endpoint_switches"].docs[0]["rev"]
    asyncio.run(endpoint_switches.set_key_paths(F.TENANT, "activity", {"notice.contact": "IT"}))
    assert cache._entries == {}
    assert env.colls["endpoint_switches"].docs[0]["rev"] == rev + 1
    _block()
    assert _full_directory_reads(env) == 2


def test_a_revision_moved_by_another_sidecar_misses_the_cache(env) -> None:
    _block()
    env.colls["endpoint_switches"].docs[0]["rev"] += 1
    _block()
    assert _full_directory_reads(env) == 2


def test_a_new_directory_sync_generation_misses_the_cache(env) -> None:
    assert {u["sid"] for u in _block()["users"]} == {F.SID_ONE}
    snap, _groups = F.directory_docs(synced_at="2027-01-12T09:00:00Z")
    snap["users"] = [u for u in snap["users"] if u["sid"] != F.SID_ONE]  # user.one left the directory
    env.colls[dstore.SNAPSHOT_COLLECTION].docs = [snap]
    assert _block()["users"] == []


def test_an_unreadable_cache_entry_reads_off_for_that_pc(env) -> None:
    _block()
    cache._entries[F.TENANT] = object()  # what a corrupted entry looks like
    assert _block() == F.OFF
    assert _block()["on"] is True  # the bad entry was dropped; the next read rebuilds it


def test_an_entry_holding_the_wrong_value_reads_off(env) -> None:
    """An impostor that would answer "yes" for everyone is never served."""
    from types import SimpleNamespace

    _block()
    entry = cache._entries[F.TENANT]
    impostor = SimpleNamespace(sids=set(), sam_names=set(), matches=lambda _user, hostname="": True)
    cache._entries[F.TENANT] = cache._Entry(key=entry.key, expires=entry.expires, value=impostor)
    assert _block() == F.OFF


def test_an_unreadable_generation_reads_off_even_with_a_fresh_entry(env) -> None:
    _block()
    env.colls[dstore.SNAPSHOT_COLLECTION].fail = True
    assert _block() == F.OFF


def test_an_expired_entry_is_never_served_when_the_recompute_fails(env, monkeypatch) -> None:
    clock = {"t": 1000.0}
    monkeypatch.setattr(cache, "_now", lambda: clock["t"])
    assert _block()["on"] is True
    clock["t"] += 61

    asked: list[bool] = []

    async def _boom(_tenant: str, *, members: bool, **_k):  # members required, as in the store
        asked.append(members)
        raise RuntimeError("directory down")

    monkeypatch.setattr(dstore, "list_groups", _boom)
    assert _block() == F.OFF
    assert asked == [True]  # the recompute's member read, not a call the contract refuses


def test_cached_and_uncached_blocks_are_the_same(env) -> None:
    warm = [_block(d) for d in ("dev-1", "dev-2")]
    cold = []
    for d in ("dev-1", "dev-2"):
        cache.clear()
        cold.append(_block(d))
    assert warm == cold
