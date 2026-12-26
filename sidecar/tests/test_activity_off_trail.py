"""W7 AS-2: endpoint activity off paths and the trail rule (CTO ruling §9 (b); design §4.6).

- Off is never blocked by the trail: it applies at once; with the trail down its row is kept on the box
  and written when the trail returns ("change recorded late" until then); the row is never lost.
- On still needs its row first: 503 and no change when the trail is down.
- Box off with "Delete all collected activity now?" (ticked by default) deletes every row; group off
  with "Delete now" deletes that group's people's rows only; each deletion writes one trail row with
  the count (SC-T09). Install flag 0 deletes every row at start (SC-T10).

Synthetic rows only.
"""

from __future__ import annotations

import asyncio
import importlib
import json
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app import audit_chain
from sidecar.app import config as config_mod
from sidecar.app.auth import Identity
from sidecar.tests import activity_test_fakes as F


@pytest.fixture
def env(monkeypatch, tmp_path):
    e = F.make_env(monkeypatch, tmp_path)
    acts = e.colls["endpoint_activity"]
    acts.docs = [
        F.activity_row(sid=F.SID_ONE, person="example\\user.one"),
        F.activity_row(sid=F.SID_THREE, person="example\\user.three"),
        F.activity_row(sid=F.SID_FOUR, person="example\\user.four"),  # disabled member of Finance
        F.activity_row(sid=F.SID_TWO, person="example\\user.two"),  # Sales
        F.activity_row(tenant="other-tenant", sid=F.SID_ONE),
    ]
    yield e
    from sidecar.app.endpoint_activity import cache

    cache.clear()


def _principal() -> Identity:
    return Identity(tenant_id=F.TENANT, user_id="root.admin", claims={}, roles=["superadmin"])


def _admin_client() -> TestClient:
    from sidecar.app.admin_identity import get_admin_identity

    routes = importlib.import_module("sidecar.app.endpoint_activity.routes")
    app = FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[get_admin_identity] = _principal
    return TestClient(app)


def _trail():
    return importlib.import_module("sidecar.app.endpoint_activity.trail")


def _off_paths():
    return importlib.import_module("sidecar.app.endpoint_activity.off_paths")


def _trail_down(monkeypatch) -> None:
    async def _down(*_a, **_k):
        raise RuntimeError("trail down")

    monkeypatch.setattr("sidecar.app.admin_audit_chain.append_admin_audit_entry", _down)


def _trail_back(monkeypatch) -> None:
    from sidecar.app import admin_audit_chain

    monkeypatch.setattr(admin_audit_chain, "append_admin_audit_entry", _REAL_APPEND)


from sidecar.app import admin_audit_chain as _aac  # noqa: E402

_REAL_APPEND = _aac.append_admin_audit_entry


def _activity(env) -> dict[str, Any]:
    return env.colls["endpoint_switches"].docs[0]["activity"]


async def _intact(env) -> None:
    rep = await audit_chain.verify_chain_report(env.rows, meta_coll=env.meta)
    assert (rep["status"], rep["ok"]) == ("intact", True), rep


def _rows_of(env, tenant: str = F.TENANT) -> set[str]:
    return {r["user_sid"] for r in env.colls["endpoint_activity"].docs if r["tenant_id"] == tenant}


# ---------------------------------------------------------------- off is never blocked by the trail


def test_box_off_with_the_trail_down_applies_at_once_and_keeps_its_row(env, monkeypatch) -> None:
    from sidecar.app.pilot import desired_state as ds

    _trail_down(monkeypatch)
    with _admin_client() as c:
        resp = c.put("/admin/endpoint-activity/box", json={"on": False, "delete_collected": False})
        assert resp.status_code == 200, resp.text
        body = resp.json()
        state = c.get("/admin/endpoint-activity").json()
    assert body["box"]["on"] is False
    assert _activity(env)["box"]["on"] is False
    assert asyncio.run(ds.build_desired_state(F.TENANT, "dev-1"))["activity"] == F.OFF
    assert env.rows.rows == []  # nothing reached the trail
    assert _trail().pending_count() == 1
    assert state["trail"]["recorded_late"] == 1
    assert state["trail"]["message"].startswith("Change recorded late")
    kept = [json.loads(line) for line in _trail().deferred_path().read_text().splitlines()]
    assert kept[0]["action"] == "endpoint_activity.box_switch" and kept[0]["details"]["on"] is False


def test_group_off_with_the_trail_down_applies_at_once(env, monkeypatch) -> None:
    _trail_down(monkeypatch)
    with _admin_client() as c:
        resp = c.put(f"/admin/endpoint-activity/groups/{F.GROUP_SID}", json={"on": False})
    assert resp.status_code == 200, resp.text
    assert _activity(env)["groups"][F.GROUP_SID]["on"] is False
    assert _trail().pending_count() == 1


@pytest.mark.parametrize(
    "path,body",
    [
        ("/admin/endpoint-activity/box", {"on": True}),
        (f"/admin/endpoint-activity/groups/{F.OTHER_GROUP_SID}", {"on": True, "people_told": True}),
        ("/admin/endpoint-activity/notice", {"contact": "IT desk", "lang": "en"}),
    ],
)
def test_on_with_the_trail_down_is_still_refused_and_changes_nothing(env, monkeypatch, path, body) -> None:
    before = json.dumps(env.colls["endpoint_switches"].docs, sort_keys=True, default=str)
    _trail_down(monkeypatch)
    with _admin_client() as c:
        resp = c.put(path, json=body)
    assert resp.status_code == 503, resp.text
    assert json.dumps(env.colls["endpoint_switches"].docs, sort_keys=True, default=str) == before
    assert _trail().pending_count() == 0  # an on is never kept to be written late


def test_the_late_row_is_written_when_the_trail_returns(env, monkeypatch) -> None:
    _trail_down(monkeypatch)
    with _admin_client() as c:
        assert c.put("/admin/endpoint-activity/box", json={"on": False, "delete_collected": False}).status_code == 200
    kept_at = json.loads(_trail().deferred_path().read_text().splitlines()[0])["at"]
    _trail_back(monkeypatch)
    assert asyncio.run(_trail().flush()) == 1
    (row,) = env.rows.rows
    assert row["action"] == "endpoint_activity.box_switch" and row["user_id"] == "root.admin"
    d = row["details"]
    assert d["on"] is False and d["recorded_late"] is True and d["changed_at"] == kept_at and d["deferred_id"]
    assert d["source_ip"]
    assert _trail().pending_count() == 0
    with _admin_client() as c:
        assert c.get("/admin/endpoint-activity").json()["trail"] == {"recorded_late": 0, "message": None}
    asyncio.run(_intact(env))
    assert asyncio.run(_trail().flush()) == 0  # written once


def test_late_rows_go_first_and_in_order_when_the_next_change_comes(env, monkeypatch) -> None:
    _trail_down(monkeypatch)
    with _admin_client() as c:
        assert c.put(f"/admin/endpoint-activity/groups/{F.GROUP_SID}", json={"on": False}).status_code == 200
        assert c.put("/admin/endpoint-activity/box", json={"on": False, "delete_collected": False}).status_code == 200
        _trail_back(monkeypatch)
        assert c.put("/admin/endpoint-activity/notice", json={"contact": "IT desk", "lang": "en"}).status_code == 200
    actions = [(r["action"], r["details"].get("recorded_late", False)) for r in env.rows.rows]
    assert actions == [
        ("endpoint_activity.group_switch", True),
        ("endpoint_activity.box_switch", True),
        ("endpoint_activity.notice", False),
    ]
    asyncio.run(_intact(env))


def test_a_late_row_survives_a_restart(env, monkeypatch) -> None:
    _trail_down(monkeypatch)
    with _admin_client() as c:
        assert c.put("/admin/endpoint-activity/box", json={"on": False, "delete_collected": False}).status_code == 200
    # Nothing in memory carries the row: a new process finds it in the file on the state volume.
    assert _trail().deferred_path().is_relative_to(env.tmp / "state")
    _trail_back(monkeypatch)
    assert _trail().pending_count() == 1
    asyncio.run(_off_paths().at_start())
    assert [r["action"] for r in env.rows.rows] == ["endpoint_activity.box_switch"]
    assert _trail().pending_count() == 0


def test_off_is_refused_only_when_neither_the_trail_nor_the_file_can_take_the_row(env, monkeypatch, tmp_path) -> None:
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x")
    monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(blocker))
    _trail_down(monkeypatch)
    with _admin_client() as c:
        resp = c.put("/admin/endpoint-activity/box", json={"on": False})
    assert resp.status_code == 503, resp.text
    assert _activity(env)["box"]["on"] is True  # never a change without a durable row


def test_a_kept_row_is_cancelled_when_the_switch_cannot_be_saved(env, monkeypatch) -> None:
    from sidecar.app import endpoint_switches

    async def _no_save(*_a, **_k):
        raise endpoint_switches.SwitchStoreError("switch store write failed: RuntimeError")

    _trail_down(monkeypatch)
    monkeypatch.setattr(endpoint_switches, "set_key_paths", _no_save)
    with _admin_client() as c:
        assert c.put("/admin/endpoint-activity/box", json={"on": False}).status_code == 503
    assert _trail().pending_count() == 0
    _trail_back(monkeypatch)
    assert asyncio.run(_trail().flush()) == 0 and env.rows.rows == []


# ---------------------------------------------------------------- SC-T09 deletions


def test_sc_t09_box_off_deletes_every_row_of_the_tenant_by_default(env) -> None:
    with _admin_client() as c:
        assert c.put("/admin/endpoint-activity/box", json={"on": False}).status_code == 200
    assert _rows_of(env) == set()
    assert _rows_of(env, "other-tenant") == {F.SID_ONE}
    deleted = [r for r in env.rows.rows if r["action"] == "endpoint_activity.rows_deleted"]
    assert len(deleted) == 1
    assert deleted[0]["details"]["scope"] == "box" and deleted[0]["details"]["rows"] == 4
    assert "delete_requested_at" not in _activity(env)["box"]
    asyncio.run(_intact(env))


def test_sc_t09_box_off_unticked_keeps_the_rows(env) -> None:
    with _admin_client() as c:
        assert c.put("/admin/endpoint-activity/box", json={"on": False, "delete_collected": False}).status_code == 200
    assert _rows_of(env) == {F.SID_ONE, F.SID_TWO, F.SID_THREE, F.SID_FOUR}
    assert [r["action"] for r in env.rows.rows] == ["endpoint_activity.box_switch"]


def test_sc_t09_group_delete_now_deletes_that_groups_people_only(env) -> None:
    with _admin_client() as c:
        resp = c.put(f"/admin/endpoint-activity/groups/{F.GROUP_SID}", json={"on": False, "delete_collected": True})
    assert resp.status_code == 200, resp.text
    assert _rows_of(env) == {F.SID_TWO}  # Finance (one, three, and disabled four) gone; Sales kept
    assert _rows_of(env, "other-tenant") == {F.SID_ONE}
    (deleted,) = [r for r in env.rows.rows if r["action"] == "endpoint_activity.rows_deleted"]
    assert deleted["details"]["scope"] == "group" and deleted["details"]["group"] == F.GROUP_SID
    assert deleted["details"]["rows"] == 3
    assert "delete_requested_at" not in _activity(env)["groups"][F.GROUP_SID]
    asyncio.run(_intact(env))


def test_sc_t09_group_off_without_delete_now_keeps_the_rows(env) -> None:
    with _admin_client() as c:
        assert c.put(f"/admin/endpoint-activity/groups/{F.GROUP_SID}", json={"on": False}).status_code == 200
    assert len(_rows_of(env)) == 4
    assert [r["action"] for r in env.rows.rows] == ["endpoint_activity.group_switch"]


def test_sc_t09_a_deletion_with_the_trail_down_still_happens_and_its_row_is_kept(env, monkeypatch) -> None:
    _trail_down(monkeypatch)
    with _admin_client() as c:
        assert c.put("/admin/endpoint-activity/box", json={"on": False}).status_code == 200
    assert _rows_of(env) == set()
    assert _trail().pending_count() == 2  # the switch row and the deletion row
    _trail_back(monkeypatch)
    asyncio.run(_trail().flush())
    assert [r["action"] for r in env.rows.rows] == ["endpoint_activity.box_switch", "endpoint_activity.rows_deleted"]
    assert env.rows.rows[1]["details"]["rows"] == 4


def test_sc_t09_a_deletion_the_store_cannot_do_stays_asked_and_is_retried(env) -> None:
    env.colls["endpoint_activity"].fail = True
    with _admin_client() as c:
        assert c.put("/admin/endpoint-activity/box", json={"on": False}).status_code == 200
    asked = _activity(env)["box"]["delete_requested_at"]
    assert asked
    env.colls["endpoint_activity"].fail = False
    done = asyncio.run(_off_paths().process_delete_requests(F.TENANT))
    assert done == {"box": 4}
    assert _rows_of(env) == set() and "delete_requested_at" not in _activity(env)["box"]


def test_a_later_delete_request_is_not_cleared_by_an_earlier_one(env) -> None:
    from sidecar.app import endpoint_switches

    asyncio.run(endpoint_switches.set_key_paths(F.TENANT, "activity", {"box.delete_requested_at": "T2"}))
    cleared = asyncio.run(endpoint_switches.clear_key_path_if(F.TENANT, "activity", "box.delete_requested_at", "T1"))
    assert cleared is False and _activity(env)["box"]["delete_requested_at"] == "T2"


# ---------------------------------------------------------------- SC-T10 install flag 0 at start


def test_sc_t10_install_flag_0_deletes_every_row_at_start(env, monkeypatch) -> None:
    from sidecar.app import retention_settings

    monkeypatch.setattr(config_mod, "AMASTAN_ACTIVITY_SENSOR_ALLOWED", False, raising=False)
    asyncio.run(retention_settings.apply_retention_overlay_at_start())
    assert env.colls["endpoint_activity"].docs == []
    (row,) = [r for r in env.rows.rows if r["action"] == "endpoint_activity.rows_deleted"]
    assert row["details"] == {**row["details"], "scope": "install_flag_off", "rows": 5}
    asyncio.run(_intact(env))


def test_sc_t10_install_flag_on_keeps_the_rows_at_start(env) -> None:
    from sidecar.app import retention_settings

    asyncio.run(retention_settings.apply_retention_overlay_at_start())
    assert len(env.colls["endpoint_activity"].docs) == 5
    assert [r for r in env.rows.rows if r["action"] == "endpoint_activity.rows_deleted"] == []


@pytest.fixture
def wipe(env, monkeypatch):
    """Install flag 0, the activity store down at start, a fast retry loop, fresh per-process state."""
    op = _off_paths()
    monkeypatch.setattr(config_mod, "AMASTAN_ACTIVITY_SENSOR_ALLOWED", False, raising=False)
    monkeypatch.setattr(op, "RETRY_SECONDS", 0.01)
    monkeypatch.setattr(op, "_install_wipe_pending", False, raising=False)
    monkeypatch.setattr(op, "_retry_task", None)
    env.colls["endpoint_activity"].fail = True
    return op


def _wiped(env) -> list[dict]:
    return [r for r in env.rows.rows if r["action"] == "endpoint_activity.rows_deleted"]


def test_sc_t10_store_down_at_start_leaves_the_wipe_pending_and_a_later_tick_does_it(env, wipe) -> None:
    """Review P2 (AS-2): the install-flag-0 wipe is not lost when the store is down at start."""
    from sidecar.app import retention_settings

    acts = env.colls["endpoint_activity"]

    async def _scenario() -> None:
        await retention_settings.apply_retention_overlay_at_start()
        assert len(acts.docs) == 5 and wipe.install_wipe_pending() is True
        task = wipe._retry_task
        assert task is not None and not task.done(), "no retry armed for the pending wipe"
        await asyncio.sleep(0.05)  # ticks while the store is still down: still pending
        assert wipe.install_wipe_pending() is True and not task.done()
        acts.fail = False
        await asyncio.wait_for(task, 5)

    asyncio.run(_scenario())
    assert acts.docs == []
    assert wipe.install_wipe_pending() is False  # done only once the store confirmed the delete
    (row,) = _wiped(env)
    assert row["details"] == {**row["details"], "scope": "install_flag_off", "rows": 5}
    asyncio.run(_intact(env))


def test_sc_t10_flag_back_to_1_before_the_retry_stops_the_pending_wipe(env, wipe, monkeypatch) -> None:
    from sidecar.app import retention_settings

    acts = env.colls["endpoint_activity"]

    async def _scenario() -> None:
        await retention_settings.apply_retention_overlay_at_start()
        assert wipe.install_wipe_pending() is True
        task = wipe._retry_task
        monkeypatch.setattr(config_mod, "AMASTAN_ACTIVITY_SENSOR_ALLOWED", True, raising=False)
        acts.fail = False
        await asyncio.wait_for(task, 5)

    asyncio.run(_scenario())
    assert len(acts.docs) == 5 and wipe.install_wipe_pending() is False
    assert _wiped(env) == []


def test_sc_t10_a_restart_with_the_flag_still_0_does_the_pending_wipe(env, wipe, monkeypatch) -> None:
    from sidecar.app import retention_settings

    acts = env.colls["endpoint_activity"]
    asyncio.run(retention_settings.apply_retention_overlay_at_start())
    assert len(acts.docs) == 5 and wipe.install_wipe_pending() is True
    # A restart: a new process, no state carried over; the flag is still 0 and the store is back.
    monkeypatch.setattr(wipe, "_install_wipe_pending", False)
    monkeypatch.setattr(wipe, "_retry_task", None)
    acts.fail = False
    asyncio.run(retention_settings.apply_retention_overlay_at_start())
    assert acts.docs == [] and wipe.install_wipe_pending() is False
    assert [r["details"]["rows"] for r in _wiped(env)] == [5]


def test_sc_t10_install_flag_0_desired_state_is_off(env, monkeypatch) -> None:
    from sidecar.app.pilot import desired_state as ds

    monkeypatch.setattr(config_mod, "AMASTAN_ACTIVITY_SENSOR_ALLOWED", False, raising=False)
    assert asyncio.run(ds.build_desired_state(F.TENANT, "dev-1"))["activity"] == F.OFF


def test_logs_of_the_off_paths_carry_counts_only(env, monkeypatch, caplog) -> None:
    import logging

    caplog.set_level(logging.DEBUG)
    _trail_down(monkeypatch)
    with _admin_client() as c:
        c.put(f"/admin/endpoint-activity/groups/{F.GROUP_SID}", json={"on": False, "delete_collected": True})
    text = "\n".join(r.getMessage() for r in caplog.records)
    for secret in (F.SID_ONE, F.SID_THREE, "user.one", "trail down", str(env.tmp)):
        assert secret not in text, secret
    assert not [r for r in caplog.records if r.exc_info]


# ---------------------------------------------------------------- Health: "change recorded late"


def _health(monkeypatch) -> dict:
    """GET /api/dashboard/health-details with every probe answered, as the Health page reads it."""
    from unittest.mock import AsyncMock, MagicMock

    from sidecar.app import database
    from sidecar.app import metrics_api as metrics_mod

    class _Resp:
        status_code = 200

    class _Client:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_a):
            return False

        async def get(self, *_a, **_k):
            return _Resp()

    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    for ff in ("FF_DNS_BLOCKING_ENABLED", "FF_OPA_ENABLED", "FF_ZTNA_ENABLED"):
        monkeypatch.setattr(config_mod, ff, False)
    monkeypatch.setattr("sidecar.app.scan.clamd.ping_clamav", AsyncMock(return_value=True))
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: _Client())
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(True, "ok")))
    redis, mongo = database.redis_client, database.mongo_client
    monkeypatch.setattr(database, "redis_client", MagicMock(ping=AsyncMock()))
    monkeypatch.setattr(database, "mongo_client", MagicMock(admin=MagicMock(command=AsyncMock())))
    principal = Identity(tenant_id=F.TENANT, user_id="auditor", claims={}, roles=["auditor"])
    try:
        return asyncio.run(metrics_mod.dashboard_health_details(principal))
    finally:  # the box's own stores again (the trail and the switches use them)
        monkeypatch.setattr(database, "redis_client", redis)
        monkeypatch.setattr(database, "mongo_client", mongo)


def test_health_says_nothing_late_when_no_row_is_kept(env, monkeypatch) -> None:
    assert _health(monkeypatch)["endpoint_activity_trail"] == {"healthy": True, "recorded_late": 0}


def test_health_says_change_recorded_late_until_the_trail_returns(env, monkeypatch) -> None:
    _trail_down(monkeypatch)
    with _admin_client() as c:
        assert c.put("/admin/endpoint-activity/box", json={"on": False, "delete_collected": False}).status_code == 200
        assert c.get("/admin/endpoint-activity").json()["trail"]["recorded_late"] == 1  # kept there too
    row = _health(monkeypatch)["endpoint_activity_trail"]
    assert row == {"healthy": False, "recorded_late": 1, "message": _trail().LATE_MESSAGE}
    assert row["message"].startswith("Change recorded late")
    _trail_back(monkeypatch)
    asyncio.run(_trail().flush())
    assert _health(monkeypatch)["endpoint_activity_trail"] == {"healthy": True, "recorded_late": 0}


def test_unreadable_late_rows_are_never_shown_as_none_late(env, monkeypatch) -> None:
    """A check that cannot verify must fail: an unreadable file is "unknown", not "0 late"."""
    path = _trail().deferred_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("")

    def _unreadable(self, *_a, **_k):
        raise PermissionError("unreadable")

    monkeypatch.setattr(type(path), "read_bytes", _unreadable)
    assert _trail().pending_count() is None
    assert _trail().status() == {"recorded_late": None, "message": _trail().UNREADABLE_MESSAGE}
    row = _health(monkeypatch)["endpoint_activity_trail"]
    assert row == {"healthy": None, "recorded_late": None, "message": _trail().UNREADABLE_MESSAGE}
