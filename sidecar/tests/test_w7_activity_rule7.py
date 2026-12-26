"""W7 rule 7 (RULING (CTO) W7 RULE 7 SELF-CHECK, items 1 and 2): endpoint activity failures are never silent.

- **Wipe pending (P1):** rows an admin turned off (box off, group off, install flag 0) that cannot be deleted yet
  (switch store or activity store down) are retried every 30 s. They show on Service status (``endpoint_activity`` row:
  how many, since when); past the 10-minute grace the row is ``fail``, the gauge
  ``swg_endpoint_activity_wipe_pending_oldest_seconds`` has passed the grace and the Prometheus rule
  ``EndpointActivityWipePending`` (``for: 10m``, promtool case tests/prometheus/alert-rules-w7-activity.test.yml)
  fires on the HA layout. Everything clears when the retry succeeds.
- **The wipe bell (RULING (CTO) W7 WIPE ALERT PATH, option A):** the sidecar opens ``endpoint_activity:wipe_overdue``
  itself once a wipe has waited past the grace, on every pack and with no Prometheus at all (the Community boxes
  run the Lite layout, whose Prometheus never loads the rule). One row per event, never re-raised by the 30 s
  retries, cleared when the wipe is done. On HA the firing alert does not give a second row (``inbox``
  ``SIDECAR_BELL_ALERTS``). The rule is mounted only by docker-compose.yml; Lite's files stay as they are.
- **Trail row lost (P2)** and **retention drop failing (P2):** a counter each, the Service status row and a bell row.
- On a box where endpoint activity is off, the row says so (never a green "working").

The helpers import the code under test inside each test, so a missing piece fails that test by name.
Synthetic rows only.
"""

from __future__ import annotations

import asyncio
import importlib
import json
import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import yaml

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.tests import activity_test_fakes as F

ROOT = Path(__file__).resolve().parents[2]
PROM = ROOT / "monitoring/prometheus"
FRAGMENT_NAME = "alert-rules-w7-activity.yml"
ALERT = "EndpointActivityWipePending"
GAUGE = "swg_endpoint_activity_wipe_pending_oldest_seconds"
TRAIL_LOST = "swg_endpoint_activity_trail_lost_total"
RETENTION_FAILURES = "swg_endpoint_activity_retention_drop_failures_total"
INBOX = "notifications_inbox"


def _signals():
    return importlib.import_module("sidecar.app.endpoint_activity.signals")


def _off_paths():
    return importlib.import_module("sidecar.app.endpoint_activity.off_paths")


def _sample(name: str) -> float:
    from prometheus_client import REGISTRY

    value = REGISTRY.get_sample_value(name)
    assert value is not None, f"{name} is not exported"
    return value


class _Db(dict):
    """``mongo_collection.database``: the inbox, and an empty collection for any other name (the retention page
    reads the sign-in log index)."""

    def __missing__(self, name: str) -> F.Coll:
        self[name] = F.Coll(name)
        return self[name]


class _Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


@pytest.fixture
def env(monkeypatch, tmp_path):
    """make_env, a Mongo client (pending deletions are kept only with one), a fake inbox, a clock we move,
    fresh per-process state."""
    e = F.make_env(monkeypatch, tmp_path)
    op = _off_paths()
    sig = _signals()
    monkeypatch.setattr(database_mod, "mongo_client", MagicMock())
    inbox = F.Coll(INBOX)
    monkeypatch.setattr(database_mod, "mongo_collection", SimpleNamespace(database=_Db({INBOX: inbox})))
    clock = _Clock()
    monkeypatch.setattr(sig, "now", clock)
    monkeypatch.setattr(op, "RETRY_SECONDS", 3600.0)  # ticks are run by hand (_tick)
    monkeypatch.setattr(op, "_install_wipe_pending", False)
    monkeypatch.setattr(op, "_pending_tenants", set())
    monkeypatch.setattr(op, "_retry_task", None)
    sig.reset()
    e.inbox, e.clock = inbox, clock
    yield e
    sig.reset()
    from sidecar.app.endpoint_activity import cache

    cache.clear()


def _row() -> dict:
    return asyncio.run(_signals().health_row())


def _bell(env, key: str) -> dict | None:
    return next((d for d in env.inbox.docs if d.get("_id") == key), None)


def _tick() -> None:
    """One retry tick of the off-path loop: ``off_paths.retry_tick``, what ``_retry_loop`` runs every 30 s."""
    asyncio.run(_off_paths().retry_tick())


def _install_wipe_pending(env, monkeypatch) -> None:
    """Install flag 0 at start with the activity store down: the wipe goes pending."""
    from sidecar.app import retention_settings

    monkeypatch.setattr(config_mod, "AMASTAN_ACTIVITY_SENSOR_ALLOWED", False, raising=False)
    env.colls["endpoint_activity"].docs = [F.activity_row(sid=F.SID_ONE)]
    env.colls["endpoint_activity"].fail = True

    async def _start() -> None:
        await retention_settings.apply_retention_overlay_at_start()
        task = _off_paths()._retry_task
        if task is not None:  # the real loop sleeps an hour here; the test ticks by hand
            task.cancel()

    asyncio.run(_start())
    assert _off_paths().install_wipe_pending() is True


def _group_off_pending(env) -> None:
    """A group off asked "Delete now" while the switch store is down: that deletion goes pending."""
    doc = env.colls["endpoint_switches"].docs[0]
    doc["activity"]["groups"][F.GROUP_SID] = {"on": False, "name": "Finance", "delete_requested_at": F.CHANGED_AT}
    env.colls["endpoint_switches"].fail = True
    asyncio.run(_off_paths().process_delete_requests(F.TENANT))
    assert F.TENANT in _off_paths()._pending_tenants


# ---------------------------------------------------------------- the pending wipe (P1)


def test_a_pending_install_wipe_shows_on_health_with_its_age(env, monkeypatch) -> None:
    _install_wipe_pending(env, monkeypatch)
    env.clock.t += 120
    row = _row()
    assert row["id"] == "endpoint_activity" and row["name"] == "Endpoint activity"
    assert row["wipe_pending"] == 1 and row["wipe_oldest_pending_seconds"] == 120
    assert row["state"] == "warn" and row["status"] == "unhealthy" and row["reason"] == "wipe_pending"
    assert row["grace_seconds"] == 600


def test_a_pending_group_deletion_shows_on_health_with_its_age(env) -> None:
    _group_off_pending(env)
    env.clock.t += 45
    row = _row()
    assert row["wipe_pending"] == 1 and row["wipe_oldest_pending_seconds"] == 45
    assert row["state"] == "warn" and row["reason"] == "wipe_pending"


def test_two_pending_scopes_count_two_and_the_oldest_sets_the_age(env, monkeypatch) -> None:
    _install_wipe_pending(env, monkeypatch)
    env.clock.t += 300
    _group_off_pending(env)
    env.clock.t += 60
    row = _row()
    assert row["wipe_pending"] == 2 and row["wipe_oldest_pending_seconds"] == 360


def test_a_wipe_pending_past_the_grace_is_fail_and_not_before(env, monkeypatch) -> None:
    sig = _signals()
    _install_wipe_pending(env, monkeypatch)
    env.clock.t += sig.GRACE_SECONDS - 1
    assert _row()["state"] == "warn"
    env.clock.t += 2
    row = _row()
    assert row["state"] == "fail" and row["status"] == "unhealthy" and row["reason"] == "wipe_overdue"
    assert "10 minutes" in row["detail"]


def test_the_gauge_follows_the_oldest_pending_wipe_past_the_grace(env, monkeypatch) -> None:
    sig = _signals()
    _install_wipe_pending(env, monkeypatch)
    assert _sample(GAUGE) > 0, "pending: the gauge must not read 0 (the rule reads > 0)"
    env.clock.t += sig.GRACE_SECONDS + 30
    _tick()  # the store is still down: still pending
    assert _sample(GAUGE) == sig.GRACE_SECONDS + 30


def test_the_gauge_reads_0_with_nothing_pending(env) -> None:
    _signals().refresh_gauge()
    assert _sample(GAUGE) == 0
    assert _row()["wipe_pending"] == 0 and _row()["wipe_oldest_pending_seconds"] == 0


def test_the_retry_that_succeeds_clears_health_and_the_gauge(env, monkeypatch) -> None:
    sig = _signals()
    _install_wipe_pending(env, monkeypatch)
    _group_off_pending(env)
    env.clock.t += sig.GRACE_SECONDS + 60
    assert _row()["state"] == "fail" and _sample(GAUGE) > sig.GRACE_SECONDS
    env.colls["endpoint_activity"].fail = False
    env.colls["endpoint_switches"].fail = False
    _tick()
    row = _row()
    assert row["wipe_pending"] == 0 and row["wipe_oldest_pending_seconds"] == 0
    # The same start could not move the expiry index either (store down): that stays said until a start or a
    # save applies it. The wipe itself is no longer the reason.
    assert row["state"] == "warn" and row["reason"] == "retention_failing"
    assert _sample(GAUGE) == 0
    assert env.colls["endpoint_activity"].docs == []


def test_a_pending_wipe_that_restarts_is_counted_from_its_new_start(env, monkeypatch) -> None:
    """The age is this process's: a restart forgets the old start (the alert's for: restarts with it)."""
    _install_wipe_pending(env, monkeypatch)
    env.clock.t += 500
    monkeypatch.setattr(_off_paths(), "_install_wipe_pending", False)  # a new process
    env.clock.t += 10
    _install_wipe_pending(env, monkeypatch)
    env.clock.t += 5
    assert _row()["wipe_oldest_pending_seconds"] == 5


# ---------------------------------------------------------------- the bell for the pending wipe (ruling A)

WIPE_KEY = "endpoint_activity:wipe_overdue"
WIPE_NAME = "endpoint_activity.wipe_overdue"


def _count_bell_writes(monkeypatch) -> dict[str, int]:
    """How many times the sidecar asked the inbox to open the wipe row."""
    from sidecar.app.notifications import inbox

    calls = {"open": 0}
    real = inbox.upsert_firing

    async def _spy(key, **kw):
        if key == WIPE_KEY:
            calls["open"] += 1
        return await real(key, **kw)

    monkeypatch.setattr(inbox, "upsert_firing", _spy)
    return calls


def _wipe_overdue(env, monkeypatch) -> None:
    """A wipe pending with the store down, ticked past the grace: the bell row is open."""
    sig = _signals()
    _install_wipe_pending(env, monkeypatch)
    env.clock.t += sig.GRACE_SECONDS + 1
    _tick()


def test_the_wipe_bell_opens_once_the_grace_has_passed_and_not_before(env, monkeypatch) -> None:
    from sidecar.app.notifications import inbox, preferences

    sig = _signals()
    _install_wipe_pending(env, monkeypatch)
    for _ in range(19):  # 19 retries: 570 s, still inside the grace
        env.clock.t += 30
        _tick()
        assert _bell(env, WIPE_KEY) is None, f"bell open after {env.clock.t - 1000:.0f} s"
    env.clock.t += sig.GRACE_SECONDS - 570 + 1
    _tick()
    row = _bell(env, WIPE_KEY)
    assert row is not None and row["state"] == inbox.OPEN, "no bell row past the grace"
    assert row["name"] == WIPE_NAME and row["severity"] == "critical" and row["link"] == "/health"
    assert row["source"] == "endpoint_activity" and row["labels"] == {"pending": "1"}
    assert row["title"] == inbox.GUIDANCE[WIPE_NAME][0]
    assert preferences.category_for(WIPE_NAME, "critical") == "system"


def test_the_wipe_bell_is_one_row_never_raised_again_by_the_retries(env, monkeypatch) -> None:
    from sidecar.app.notifications import inbox

    calls = _count_bell_writes(monkeypatch)
    _wipe_overdue(env, monkeypatch)
    for _ in range(40):  # 20 minutes more of 30 s retries, the store still down
        env.clock.t += 30
        _tick()
    assert calls["open"] == 1, f"the wipe bell was written {calls['open']} times for one event"
    rows = [d for d in env.inbox.docs if d.get("name") == WIPE_NAME]
    assert len(rows) == 1 and rows[0]["state"] == inbox.OPEN and rows[0]["count"] == 1


def test_the_wipe_bell_clears_when_the_wipe_completes(env, monkeypatch) -> None:
    from sidecar.app.notifications import inbox

    _wipe_overdue(env, monkeypatch)
    _tick()
    assert _bell(env, WIPE_KEY)["state"] == inbox.OPEN, "still pending: the row stays open"
    env.colls["endpoint_activity"].fail = False
    env.clock.t += 30
    _tick()
    assert env.colls["endpoint_activity"].docs == []
    assert _bell(env, WIPE_KEY)["state"] == inbox.RESOLVED, "the wipe is done: the bell row must clear"
    assert _sample(GAUGE) == 0


def test_the_wipe_bell_fires_and_clears_with_no_alertmanager_at_all(env, monkeypatch) -> None:
    """The Community boxes (Lite layout) load no rule: the bell must not depend on Prometheus or Alertmanager."""
    from sidecar.app.notifications import inbox

    def _no_alertmanager(*_a, **_k):
        raise AssertionError("the wipe bell must not need Alertmanager")

    monkeypatch.setattr(inbox, "sync_alertmanager", _no_alertmanager)
    monkeypatch.setattr(inbox, "sync_if_due", _no_alertmanager)
    _wipe_overdue(env, monkeypatch)
    assert _bell(env, WIPE_KEY)["state"] == inbox.OPEN
    env.colls["endpoint_activity"].fail = False
    _tick()
    assert _bell(env, WIPE_KEY)["state"] == inbox.RESOLVED
    assert all(not str(d.get("_id", "")).startswith("am:") for d in env.inbox.docs)


def test_a_wipe_bell_that_could_not_be_written_is_tried_again_next_tick(env, monkeypatch) -> None:
    from sidecar.app.notifications import inbox

    real, failures = inbox.upsert_firing, {"left": 1}

    async def _once_down(key, **kw):
        if key == WIPE_KEY and failures["left"]:
            failures["left"] -= 1
            raise TimeoutError("inbox store slow")
        return await real(key, **kw)

    monkeypatch.setattr(inbox, "upsert_firing", _once_down)
    _wipe_overdue(env, monkeypatch)
    assert _bell(env, WIPE_KEY) is None
    env.clock.t += 30
    _tick()
    assert _bell(env, WIPE_KEY)["state"] == inbox.OPEN, "a bell write that failed must be retried"


def test_a_wipe_bell_left_open_by_an_earlier_process_clears_at_start_when_nothing_waits(env) -> None:
    from sidecar.app import retention_settings
    from sidecar.app.notifications import inbox

    env.inbox.docs.append({"_id": WIPE_KEY, "name": WIPE_NAME, "state": inbox.OPEN, "source": "endpoint_activity"})
    asyncio.run(retention_settings.apply_retention_overlay_at_start())
    assert _bell(env, WIPE_KEY)["state"] == inbox.RESOLVED


def test_the_wipe_bell_has_plain_guidance_naming_the_service_status_page() -> None:
    from sidecar.app.notifications import inbox

    title, todo = inbox.GUIDANCE[WIPE_NAME]
    assert "still stored" in title.lower()
    for words in ("turned", "database", "30 seconds", "by itself", "System › Service status"):
        assert words in todo, words


def test_on_ha_a_wipe_overdue_with_the_alert_firing_gives_exactly_one_bell_row(env, monkeypatch) -> None:
    """HA loads the rule: the sidecar's row and the firing EndpointActivityWipePending alert are one event, so one
    bell row (the alert stays out of the bell; Alertmanager still pages it)."""
    from sidecar.app.notifications import inbox

    class _Resp:
        status_code = 200

        def __init__(self, body):
            self._body = body

        def json(self):
            return self._body

    class _Client:
        def __init__(self, body):
            self.body = body

        async def get(self, *_a, **_k):
            return _Resp(self.body)

    wipe_alert = {"labels": {"alertname": ALERT, "severity": "critical", "instance": "sidecar-a:8000"},
                  "annotations": {"summary": "s"}, "fingerprint": "fp-w7", "status": {}}
    other = {"labels": {"alertname": "SomethingElseDown", "severity": "warning"},
             "annotations": {"summary": "o"}, "fingerprint": "fp-other", "status": {}}
    _wipe_overdue(env, monkeypatch)
    for _ in range(3):  # the sync runs every 30 s while both fire
        asyncio.run(inbox.sync_alertmanager(_Client([wipe_alert, other]), "http://alertmanager:9093"))
        env.clock.t += 30
        _tick()
    assert _bell(env, "am:fp-other") is not None, "the sync ran (the other alert has its row)"
    wipe_rows = [d for d in env.inbox.docs if d.get("name") in (ALERT, WIPE_NAME) and d.get("state") == inbox.OPEN]
    assert [d["_id"] for d in wipe_rows] == [WIPE_KEY], wipe_rows


# ---------------------------------------------------------------- a lost trail row (P2)


def test_a_lost_trail_row_moves_its_counter_shows_on_health_and_rings_the_bell(env, monkeypatch) -> None:
    from sidecar.app.endpoint_activity import trail
    from sidecar.app.notifications import inbox, preferences

    async def _no_trail(*_a, **_k):
        raise trail.TrailUnavailable("trail and late-row file down")

    monkeypatch.setattr(trail, "record", _no_trail)
    before = _sample(TRAIL_LOST)
    env.colls["endpoint_activity"].docs = [F.activity_row(sid=F.SID_ONE), F.activity_row(sid=F.SID_TWO)]
    env.colls["endpoint_switches"].docs[0]["activity"]["box"]["delete_requested_at"] = F.CHANGED_AT
    done = asyncio.run(_off_paths().process_delete_requests(F.TENANT))
    assert done == {"box": 2} and env.colls["endpoint_activity"].docs == []
    assert _sample(TRAIL_LOST) == before + 1
    row = _row()
    assert row["trail_lost_total"] == 1 and row["trail_lost_last_at"]
    assert row["state"] == "warn" and row["reason"] == "trail_lost"
    bell = _bell(env, "endpoint_activity:trail_lost")
    assert bell is not None and bell["state"] == inbox.OPEN and bell["severity"] == "warning"
    assert bell["name"] == "endpoint_activity.trail_lost" and bell["link"] == "/health"
    assert bell["title"] == inbox.GUIDANCE["endpoint_activity.trail_lost"][0]
    assert "2" in bell["summary"]
    assert preferences.category_for("endpoint_activity.trail_lost", "warning") == "system"


# ---------------------------------------------------------------- a failing retention drop (P2)


def test_a_retention_drop_failing_at_start_moves_its_counter_and_rings_the_bell(env) -> None:
    from sidecar.app import retention_settings
    from sidecar.app.notifications import inbox, preferences

    before = _sample(RETENTION_FAILURES)
    env.colls["endpoint_activity"].fail = True  # the expiry index cannot be moved
    asyncio.run(retention_settings.apply_retention_overlay_at_start())
    assert _sample(RETENTION_FAILURES) == before + 1
    row = _row()
    assert row["retention_drop_failures_total"] == 1 and row["retention_drop_last_failure_at"]
    assert row["state"] == "warn" and row["reason"] == "retention_failing"
    bell = _bell(env, "endpoint_activity:retention_failing")
    assert bell is not None and bell["state"] == inbox.OPEN and bell["link"] == "/settings/retention"
    assert bell["title"] == inbox.GUIDANCE["endpoint_activity.retention_failing"][0]
    assert preferences.category_for("endpoint_activity.retention_failing", "warning") == "system"
    # The next start applies it: the bell clears, the row is back to ok, the total stays.
    env.colls["endpoint_activity"].fail = False
    asyncio.run(retention_settings.apply_retention_overlay_at_start())
    assert _bell(env, "endpoint_activity:retention_failing")["state"] == inbox.RESOLVED
    row = _row()
    assert row["state"] == "ok" and row["retention_drop_failures_total"] == 1


def test_a_retention_drop_failing_on_save_moves_its_counter(env, monkeypatch) -> None:
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from sidecar.app import retention_settings
    from sidecar.app.admin_identity import get_admin_identity
    from sidecar.app.auth import Identity
    from sidecar.app.endpoint_activity import store

    async def _not_moved(_days):
        raise store.StoreUnavailable("activity store expiry index timed out")

    monkeypatch.setattr(store, "apply_ttl", _not_moved)
    before = _sample(RETENTION_FAILURES)
    app = FastAPI()
    app.include_router(retention_settings.router)
    principal = Identity(tenant_id=F.TENANT, user_id="root.admin", claims={}, roles=["superadmin"])
    app.dependency_overrides[get_admin_identity] = lambda: principal
    with TestClient(app) as c:
        resp = c.put("/admin/settings/retention", json={"endpoint_activity": 14})
    assert resp.status_code == 200, resp.text
    assert _sample(RETENTION_FAILURES) == before + 1
    assert _row()["reason"] == "retention_failing"
    assert _bell(env, "endpoint_activity:retention_failing") is not None


def test_an_unreadable_saved_retention_at_start_counts_as_a_failing_drop(env, monkeypatch) -> None:
    from sidecar.app import retention_settings
    from sidecar.app.endpoint_activity import policy

    async def _bad():
        raise ValueError("saved value is not a day count")

    monkeypatch.setattr(policy, "retention_days_now", _bad)
    before = _sample(RETENTION_FAILURES)
    asyncio.run(retention_settings.apply_retention_overlay_at_start())
    assert _sample(RETENTION_FAILURES) == before + 1
    assert _row()["reason"] == "retention_failing"


# ---------------------------------------------------------------- off / never enabled


def test_install_flag_0_with_nothing_pending_says_off_never_working(env, monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "AMASTAN_ACTIVITY_SENSOR_ALLOWED", False, raising=False)
    row = _row()
    assert row["state"] == "off" and row["status"] == "not_configured" and row["reason"] == "off_install"
    assert "off" in row["detail"].lower() and "nothing" in row["detail"].lower()
    assert row["status"] != "healthy"


def test_box_switch_never_turned_on_says_off(env) -> None:
    env.colls["endpoint_switches"].docs = []  # never switched on: no switch document at all
    row = _row()
    assert row["state"] == "off" and row["status"] == "not_configured" and row["reason"] == "off_box"


def test_box_switched_off_says_off(env) -> None:
    env.colls["endpoint_switches"].docs[0]["activity"]["box"]["on"] = False
    assert _row()["reason"] == "off_box"


def test_on_with_nothing_wrong_is_ok(env) -> None:
    row = _row()
    assert row["state"] == "ok" and row["status"] == "healthy" and row["reason"] == "ok"
    assert row["trail_lost_total"] == 0 and row["retention_drop_failures_total"] == 0


def test_an_unreadable_switch_store_is_never_called_off(env) -> None:
    env.colls["endpoint_switches"].fail = True
    row = _row()
    assert row["reason"] not in ("off_box", "off_install")


def test_the_row_is_an_optional_sensor_that_never_gates_edge_ready(env) -> None:
    row = _row()
    assert row["group"] == "sensor"
    assert "process" in row["honesty"] and "bell" in row["honesty"]


# ---------------------------------------------------------------- grace, rule, wiring


def _rule() -> dict:
    path = PROM / FRAGMENT_NAME
    assert path.is_file(), f"missing {path.relative_to(ROOT)}"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    rules = [r for g in doc.get("groups") or [] for r in g.get("rules") or [] if r.get("alert") == ALERT]
    assert len(rules) == 1, rules
    return rules[0]


def _seconds(text: str) -> int:
    m = re.fullmatch(r"(\d+)([smh])", str(text).strip())
    assert m, text
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600}[m.group(2)]


def test_the_grace_is_10_minutes_20_retries_and_the_rule_waits_exactly_that() -> None:
    sig, op = _signals(), _off_paths()
    assert sig.GRACE_SECONDS == 600 == 20 * op.RETRY_SECONDS
    rule = _rule()
    assert _seconds(rule["for"]) == sig.GRACE_SECONDS
    assert GAUGE in rule["expr"] and re.search(r">\s*0\s*$", rule["expr"].strip()), rule["expr"]
    assert rule["labels"]["severity"] == "critical"
    assert "still stored" in rule["annotations"]["summary"]


def test_the_rule_has_a_promtool_case() -> None:
    case = ROOT / "tests/prometheus/alert-rules-w7-activity.test.yml"
    text = case.read_text(encoding="utf-8")
    assert FRAGMENT_NAME in text and f"alertname: {ALERT}" in text and GAUGE in text


def test_the_ha_and_base_prometheus_configs_load_the_rule_and_lite_s_does_not() -> None:
    """Ruling A: prometheus-ha.yml (lab ``ha``) and prometheus.yml (obs-lite) list the rule; prometheus-standard.yml
    is what every Lite-layout box (the Community packs, lab ``standard`` and ``lite``) reads, and Lite is frozen."""
    for name in ("prometheus.yml", "prometheus-ha.yml"):
        cfg = yaml.safe_load((PROM / name).read_text(encoding="utf-8"))
        files = cfg.get("rule_files") or []
        assert f"/etc/prometheus/{FRAGMENT_NAME}" in files, name
        assert "sidecar" in {j.get("job_name") for j in cfg.get("scrape_configs") or []}, name
    standard = (PROM / "prometheus-standard.yml").read_text(encoding="utf-8")
    assert FRAGMENT_NAME not in standard, "prometheus-standard.yml is read by Lite: it must not list the rule"


def test_only_docker_compose_mounts_the_rule_wherever_its_config_lists_it() -> None:
    """Prometheus skips a rule file that is not there without a word: every service whose config lists the rule
    mounts it (docker-compose.yml prometheus and prometheus_ha). No layout file mounts it (Lite is frozen)."""
    from sidecar.tests.test_w6f_laba_alerts import _ComposeLoader, _compose_files

    lists_it = {n for n in ("prometheus.yml", "prometheus-standard.yml", "prometheus-ha.yml")
                if FRAGMENT_NAME in (PROM / n).read_text(encoding="utf-8")}
    mounted, missing = [], []
    for path in _compose_files():
        rel = str(path.relative_to(ROOT))
        doc = yaml.load(path.read_text(encoding="utf-8"), Loader=_ComposeLoader) or {}
        for svc_name, svc in (doc.get("services") or {}).items():
            vols = [str(v) for v in (svc or {}).get("volumes") or []]
            if any(FRAGMENT_NAME in v for v in vols):
                mounted.append(f"{rel} {svc_name}")
            cfgs = {m.group(1) for v in vols
                    if (m := re.search(r"(prometheus(?:-ha|-standard)?\.yml):/etc/prometheus/prometheus\.yml", v))}
            if cfgs & lists_it and not any(
                v.startswith(f"./monitoring/prometheus/{FRAGMENT_NAME}:/etc/prometheus/{FRAGMENT_NAME}") for v in vols
            ):
                missing.append(f"{rel} service {svc_name}")
    assert not missing, "\n".join(missing)
    assert sorted(mounted) == ["docker-compose.yml prometheus", "docker-compose.yml prometheus_ha"], mounted


# ---------------------------------------------------------------- console strings (en, fr, ar)


_REASON_KEYS = {
    "ok": "ok",
    "off_install": "offInstall",
    "off_box": "offBox",
    "wipe_pending": "wipePending",
    "wipe_overdue": "wipeOverdue",
    "trail_lost": "trailLost",
    "retention_failing": "retentionFailing",
}
_BELL_KEYS = ("wipeOverdue", "trailLost", "retentionFailing")
# The page the bell text sends the admin to, by its menu path (common.nav2.system › common.nav2.status).
_SERVICE_STATUS_PATH = {"en-US": "System › Service status", "fr-FR": "Système › État des services",
                        "ar-SA": "النظام › صحة الخدمة"}


def _locale(lng: str) -> dict:
    return json.loads((ROOT / f"admin-ui/src/i18n/locales/{lng}/system.json").read_text(encoding="utf-8"))


def test_every_reason_and_bell_item_has_its_words_in_en_fr_and_ar() -> None:
    assert set(_REASON_KEYS) == set(_signals().REASONS)
    bundles = {lng: _locale(lng)["healthPage"] for lng in ("en-US", "fr-FR", "ar-SA")}
    for lng, hp in bundles.items():
        assert hp["components"]["endpoint_activity"].strip(), lng
        ea = hp["endpointActivity"]
        texts = [ea[k] for k in _REASON_KEYS.values()]
        texts += [ea["bell"][k][f] for k in _BELL_KEYS for f in ("title", "todo")]
        assert all(isinstance(t, str) and t.strip() for t in texts), lng
    en, fr, ar = (bundles[lng] for lng in ("en-US", "fr-FR", "ar-SA"))
    assert ar["components"]["endpoint_activity"] != en["components"]["endpoint_activity"]
    for key in _REASON_KEYS.values():
        assert fr["endpointActivity"][key] != en["endpointActivity"][key], key
        assert re.search(r"[؀-ۿ]", ar["endpointActivity"][key]), key
    for key in _BELL_KEYS:
        for f in ("title", "todo"):
            assert fr["endpointActivity"]["bell"][key][f] != en["endpointActivity"]["bell"][key][f], (key, f)
            assert re.search(r"[؀-ۿ]", ar["endpointActivity"]["bell"][key][f]), (key, f)


def test_every_bell_text_names_the_service_status_page_by_its_menu_path() -> None:
    from sidecar.app.notifications import inbox

    for lng, page in _SERVICE_STATUS_PATH.items():
        bell = _locale(lng)["healthPage"]["endpointActivity"]["bell"]
        for key in _BELL_KEYS:
            assert page in bell[key]["todo"], (lng, key)
    for name in (WIPE_NAME, "endpoint_activity.trail_lost", "endpoint_activity.retention_failing"):
        assert _SERVICE_STATUS_PATH["en-US"] in inbox.GUIDANCE[name][1], name


# ---------------------------------------------------------------- per-process state never leaks into the next test
# Found by the scoped run (test_admin_audit_rbac.py::test_auditor_forbidden_on_policy_post, then
# test_pf2_keycloak_health_sso.py): an app start with the install flag 0 and no activity store leaves the install
# wipe pending in off_paths, and its retry task dies with that test's event loop; the next test's Service status
# then showed Endpoint activity "unhealthy". The two tests below run in file order: the first leaves that state
# exactly as such a start does, the second must start clean (the conftest autouse reset). Alone, the second passes.


def test_state_leak_probe_1_an_app_start_with_the_store_down_leaves_a_pending_wipe(monkeypatch) -> None:
    from sidecar.app.endpoint_activity import store

    async def _down(_tenant):
        raise store.StoreUnavailable("no activity store in this test")

    monkeypatch.setattr(config_mod, "AMASTAN_ACTIVITY_SENSOR_ALLOWED", False, raising=False)
    monkeypatch.setattr(store, "delete_all", _down)
    asyncio.run(_off_paths().delete_all_if_install_flag_off())  # what at_start does first; the loop then closes
    assert _off_paths().install_wipe_pending() is True and _off_paths().pending_since()


def test_state_leak_probe_2_the_next_test_starts_with_no_pending_wipe() -> None:
    op = _off_paths()
    assert op.install_wipe_pending() is False, "the previous test's pending install wipe leaked into this one"
    assert op.pending_since() == [] and not op._pending_tenants and not op._pending_since
    assert op._retry_task is None or not op._retry_task.done(), "a dead retry task leaked from the previous test"
    row = _row()
    assert row["wipe_pending"] == 0 and row["reason"] not in ("wipe_pending", "wipe_overdue"), row
