"""AI guard inbox alerts: opened from the doctor rows, resolved when they are ok again."""

from __future__ import annotations

import time

import pytest

from sidecar.app.ai_pack import gate, policy_store
from sidecar.app.ai_pack.policy_model import KeywordRule, StoredPolicy
from sidecar.app.honesty import routes
from sidecar.app.notifications import inbox
from sidecar.tests.test_notifications_inbox import FakeColl, coll  # noqa: F401


def _rows(**status):
    base = {"ai_guard_health": "ok", "ai_guard_isolation": "ok", "ai_guard_cluster": "ok", "ai_guard_policy": "ok",
            "ai_guard_drill": "ok", "ai_guard_chain": "ok", "ai_guard_gap": "ok"}
    base.update(status)
    return [{"id": k, "status": v, "detail": "x"} for k, v in base.items()]


@pytest.fixture
def doctor(monkeypatch):
    state = {"rows": _rows(), "keywords": []}

    async def rows():
        return state["rows"]

    async def stored():
        return StoredPolicy(keywords=state["keywords"])

    monkeypatch.setattr(routes, "_ai_guard_rows", rows)
    monkeypatch.setattr(policy_store, "load_stored", stored)
    return state


def _open(coll):
    return {k: d for k, d in coll.docs.items() if k.startswith("ai:") and d["state"] == inbox.OPEN}


async def test_drill_failure_opens_and_recovery_resolves(coll, doctor):
    await inbox.sync_ai_guard()
    assert _open(coll) == {}
    doctor["rows"] = _rows(ai_guard_drill="fail")
    await inbox.sync_ai_guard()
    row = coll.docs["ai:ai.drill_failed"]
    assert row["state"] == inbox.OPEN and row["severity"] == "critical" and row["source"] == "ai_guard"
    assert row["title"] and row["what_to_do"]
    await inbox.sync_ai_guard()
    assert coll.docs["ai:ai.drill_failed"]["count"] == 1        # one problem, not one per tick
    doctor["rows"] = _rows()
    await inbox.sync_ai_guard()
    assert coll.docs["ai:ai.drill_failed"]["state"] == inbox.RESOLVED


@pytest.mark.parametrize("rows,name,severity", [
    ({"ai_guard_health": "down"}, "ai.guard_down", "critical"),
    ({"ai_guard_cluster": "down"}, "ai.guard_down", "critical"),
    ({"ai_guard_isolation": "fail"}, "ai.isolation_failed", "critical"),
    ({"ai_guard_policy": "degraded"}, "ai.policy_stale", "warning"),
    ({"ai_guard_policy": "down"}, "ai.policy_stale", "warning"),
    ({"ai_guard_chain": "fail"}, "ai.chain_failed", "critical"),
])
async def test_each_alert_name_and_severity(rows, name, severity, coll, doctor):
    doctor["rows"] = _rows(**rows)
    await inbox.sync_ai_guard()
    assert set(_open(coll)) == {f"ai:{name}"}
    assert coll.docs[f"ai:{name}"]["severity"] == severity


async def test_old_preview_rules_raise_keywords_ready(coll, doctor):
    now = time.time()
    def kw(state, age_days, i):
        return KeywordRule(id=f"kw_0000000{i}", name="n", phrases=["secret plan"], action="warn", state=state,
                           created_at=now - age_days * 86400, created_by="u")
    doctor["keywords"] = [kw("preview", 3, 1), kw("enforce", 30, 2)]
    await inbox.sync_ai_guard()
    assert _open(coll) == {}
    doctor["keywords"] = [kw("preview", 8, 3)]
    await inbox.sync_ai_guard()
    row = coll.docs["ai:ai.keywords_ready"]
    assert row["state"] == inbox.OPEN and row["severity"] == "info"
    doctor["keywords"] = [kw("enforce", 8, 3)]
    await inbox.sync_ai_guard()
    assert coll.docs["ai:ai.keywords_ready"]["state"] == inbox.RESOLVED


async def test_keywords_ready_counts_from_when_the_rule_last_entered_preview(coll, doctor):
    """m5: a month-old rule whose phrases changed yesterday is back in preview since yesterday: not ready yet,
    as the AI rules page says."""
    now = time.time()
    rule = KeywordRule(id="kw_00000004", name="n", phrases=["secret plan"], action="warn", state="preview",
                       created_at=now - 30 * 86400, created_by="u", preview_since=now - 86400)
    doctor["keywords"] = [rule]
    await inbox.sync_ai_guard()
    assert "ai:ai.keywords_ready" not in _open(coll)
    doctor["keywords"] = [rule.model_copy(update={"preview_since": now - 8 * 86400})]
    await inbox.sync_ai_guard()
    assert "ai:ai.keywords_ready" in _open(coll)


async def test_module_off_resolves_everything(coll, doctor):
    doctor["rows"] = _rows(ai_guard_drill="fail", ai_guard_chain="fail")
    await inbox.sync_ai_guard()
    assert len(_open(coll)) == 2
    doctor["rows"] = []                                       # the module is off: the doctor shows no AI rows
    await inbox.sync_ai_guard()
    assert _open(coll) == {}


def test_guidance_names_the_pages_and_keeps_to_the_wording_rules():
    for name in ("ai.guard_down", "ai.isolation_failed", "ai.drill_failed", "ai.policy_stale", "ai.chain_failed",
                 "ai.keywords_ready"):
        title, todo = inbox.GUIDANCE[name]
        text = f"{title} {todo}".lower()
        assert title and todo
        for banned in ("stops all leaks", "safe", "compliant", "certified", "fully inspected"):
            assert banned not in text


async def test_a_stale_chain_check_is_not_a_chain_failure(coll, monkeypatch):
    """An unknown (stale) chain row opens nothing; refused writes (a fail row) open ai.chain_failed."""
    from sidecar.app import database
    from sidecar.tests.test_ai_pack_doctor import KV, _chain, _fake_drill, _fake_envoy, _run, _beat, ISO_OK, KEY, NOW

    kv = KV({KEY: _beat(ISO_OK), "ai:policy:version": "abc123abc123", "ai:chain:status": _chain(ran_at=NOW - 30 * 3600)})
    monkeypatch.setattr(gate, "ai_guard_available", lambda: True)
    monkeypatch.setattr(routes, "_now", lambda: NOW + 10)
    monkeypatch.setattr(database, "redis_client", kv)
    monkeypatch.setattr(database, "authenticated_collection", lambda n: type("C", (), {"find_one": staticmethod(lambda *a, **k: _none())})())
    _fake_envoy(monkeypatch)
    _fake_drill(monkeypatch, _run())

    async def stored():
        return StoredPolicy()

    monkeypatch.setattr(policy_store, "load_stored", stored)
    await inbox.sync_ai_guard()
    assert "ai:ai.chain_failed" not in _open(coll)
    kv.kv["ai:events:refused"] = "1"
    await inbox.sync_ai_guard()
    assert "ai:ai.chain_failed" in _open(coll)


async def _none():
    return None


@pytest.mark.parametrize("name,row", [("ai.drill_failed", "ai_guard_drill"), ("ai.guard_down", "ai_guard_cluster"),
                                     ("ai.isolation_failed", "ai_guard_isolation"), ("ai.policy_stale", "ai_guard_policy"),
                                     ("ai.chain_failed", "ai_guard_chain")])
async def test_an_unknown_row_leaves_an_open_alert_open(name, row, coll, doctor):
    bad = {"ai.drill_failed": "fail", "ai.guard_down": "down", "ai.isolation_failed": "fail",
           "ai.policy_stale": "degraded", "ai.chain_failed": "fail"}[name]
    doctor["rows"] = _rows(**{row: bad})
    await inbox.sync_ai_guard()
    assert coll.docs[f"ai:{name}"]["state"] == inbox.OPEN
    doctor["rows"] = _rows(**{row: "unknown"})
    await inbox.sync_ai_guard()
    assert coll.docs[f"ai:{name}"]["state"] == inbox.OPEN        # not resolved: the problem is not known to be gone
    doctor["rows"] = _rows(**{row: "ok"})
    await inbox.sync_ai_guard()
    assert coll.docs[f"ai:{name}"]["state"] == inbox.RESOLVED


async def test_the_leader_loop_opens_a_failed_drill_alert_with_nobody_logged_in(coll, doctor, monkeypatch):
    """I4: the AI pack task (leader) syncs the AI alerts each tick; no GET /notifications/inbox is made, so the
    alert opens (and notify_dispatch can mail it) with nobody in the Admin UI."""
    from sidecar.app.ai_pack import tasks

    t = {"now": 1_800_000_000.0, "ticks": 0}

    async def drill_fails(now):          # the hourly drill runs and stores a failed run: the doctor row reads fail
        doctor["rows"] = _rows(ai_guard_drill="fail")
        return True

    async def no_gap(now):
        return False

    async def inbox_route(*a, **k):      # the bell's GET /notifications/inbox sync: must not be what opens it
        raise AssertionError("the /inbox sync was called")

    async def sleep(s):
        t["ticks"] += 1
        if t["ticks"] > 2:
            raise StopAsyncIteration
        t["now"] += s

    monkeypatch.setattr(tasks, "maybe_drill", drill_fails)
    monkeypatch.setattr(tasks, "gap_step", no_gap)
    monkeypatch.setattr(inbox, "sync_if_due", inbox_route)
    with pytest.raises(StopAsyncIteration):
        await tasks.ai_pack_task(clock=lambda: t["now"], sleep=sleep, is_leader=lambda: True)
    row = coll.docs["ai:ai.drill_failed"]
    assert row["state"] == inbox.OPEN and row["severity"] == "critical"


async def test_a_failing_alert_sync_does_not_end_the_loop(monkeypatch, caplog):
    from sidecar.app.ai_pack import tasks

    t = {"now": 1_800_000_000.0, "ticks": 0, "syncs": 0}

    async def nothing(now):
        return False

    async def boom():
        t["syncs"] += 1
        raise RuntimeError("secret text never logged")

    async def sleep(s):
        t["ticks"] += 1
        if t["ticks"] > 3:
            raise StopAsyncIteration
        t["now"] += s

    monkeypatch.setattr(tasks, "maybe_drill", nothing)
    monkeypatch.setattr(tasks, "gap_step", nothing)
    monkeypatch.setattr(tasks, "sync_alerts", boom)
    with pytest.raises(StopAsyncIteration):
        await tasks.ai_pack_task(clock=lambda: t["now"], sleep=sleep, is_leader=lambda: True)
    assert t["syncs"] == 4
    assert "ai alerts sync failed (RuntimeError)" in caplog.text and "secret text" not in caplog.text
