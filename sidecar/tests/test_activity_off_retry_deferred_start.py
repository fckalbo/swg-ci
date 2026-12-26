"""W7 AS-2 (review P2 fix 2) across a deferred start: the endpoint activity store is down while Redis comes back.

The world of ``test_sidecar_starts_without_redis`` (the real lifespan, Redis refusing at start), with the
install flag at 0 and the activity store down. When Redis answers, the deferred start-up step runs
``off_paths.at_start``; the install-flag-0 wipe cannot be done and goes pending. Then:

- the retry loop runs as exactly one task (``endpoint_activity_off_retry``), never a second one;
- once the store is back it does the wipe and stops (nothing else pending);
- no retry task is left once the app has shut down, even while the wipe is still pending.

Synthetic rows only.
"""

from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.endpoint_activity import off_paths
from sidecar.tests import activity_test_fakes as F
from sidecar.tests.test_audit_chain_verify_w2 import KEY, MemColl, MemMeta
from sidecar.tests.test_sidecar_starts_without_redis import (  # noqa: F401 - pytest fixtures
    _closed_redis_breaker,
    _tracked_task_names,
    _wait_until,
    no_redis,
)

RETRY = "endpoint_activity_off_retry"
ROWS = 4


@pytest.fixture
def store_down(no_redis: dict, monkeypatch: pytest.MonkeyPatch, tmp_path) -> dict:
    """Install flag 0, activity rows on the box, the activity store down, a working trail, a fast loop."""
    monkeypatch.setattr(config_mod, "AMASTAN_ACTIVITY_SENSOR_ALLOWED", False, raising=False)
    monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(tmp_path / "state"))
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    rows, meta = MemColl(), MemMeta()
    monkeypatch.setattr(database_mod, "admin_audit_collection", rows)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(off_paths, "RETRY_SECONDS", 0.05)
    monkeypatch.setattr(off_paths, "_install_wipe_pending", False)
    monkeypatch.setattr(off_paths, "_pending_tenants", set())
    monkeypatch.setattr(off_paths, "_retry_task", None)
    activity = no_redis["activity"]
    activity.docs = [F.activity_row(sid=F.SID_ONE, device=f"dev-{i}") for i in range(ROWS)]
    activity.fail = True
    return {**no_redis, "trail_rows": rows}


def _retry_tasks() -> int:
    return _tracked_task_names()[RETRY]


def test_the_retry_loop_runs_once_and_stops_when_the_wipe_is_done(store_down: dict) -> None:
    rds, activity = store_down["redis"], store_down["activity"]
    with TestClient(app_main.app):
        time.sleep(0.3)  # Redis still refuses: the deferred step has not run, nothing is pending
        assert _retry_tasks() == 0 and off_paths.install_wipe_pending() is False

        rds.down = False
        assert _wait_until(off_paths.install_wipe_pending), "the wipe did not go pending"
        assert _wait_until(lambda: _retry_tasks() == 1), _tracked_task_names()
        task = off_paths._retry_task
        seen = []
        for _ in range(15):  # about 15 loop ticks with the store still down
            seen.append(_retry_tasks())
            time.sleep(0.05)
        assert seen == [1] * len(seen), seen  # never a second retry loop
        assert off_paths._retry_task is task and off_paths.install_wipe_pending() is True
        assert len(activity.docs) == ROWS

        activity.fail = False
        assert _wait_until(lambda: activity.docs == [] and _retry_tasks() == 0), _tracked_task_names()
        assert off_paths.install_wipe_pending() is False and task.done() and not task.cancelled()
        (row,) = [r for r in store_down["trail_rows"].rows if r["action"] == "endpoint_activity.rows_deleted"]
        assert row["details"]["scope"] == "install_flag_off" and row["details"]["rows"] == ROWS
    assert _retry_tasks() == 0


def test_no_retry_task_outlives_the_app_while_the_wipe_is_still_pending(store_down: dict) -> None:
    rds = store_down["redis"]
    with TestClient(app_main.app):
        rds.down = False
        assert _wait_until(lambda: _retry_tasks() == 1), _tracked_task_names()
        task = off_paths._retry_task
    assert _retry_tasks() == 0
    assert task.done(), "the retry loop outlived the app"
    assert len(store_down["activity"].docs) == ROWS  # still pending: retried at the next start
