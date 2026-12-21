"""OPS-06 (broken hunt 2026-12-21): the phishing and email-link intel lists (``ioc:*``, 48 h TTL)
were written only by a manual **Sync now**. Nothing scheduled that sync, so the lists went dark two
days later. The IntelFeedsStale alert read an age snapshot taken at write time (near 0 for ever), so
it could not fire on its own, and its text sent the customer to ``swg-admin``, which the appliance
does not ship.
"""

from __future__ import annotations

import inspect
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
import yaml

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.intel import metrics as intel_metrics
from sidecar.app.intel import service
from sidecar.tests.conftest import FakeRedis

ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / "monitoring/prometheus/alert-rules.yml"


def _scheduler():
    from sidecar.app.intel import scheduler

    return scheduler


# --- the schedule ---------------------------------------------------------------------------


async def _start_leader_workers(monkeypatch: pytest.MonkeyPatch, *, threat_feed: bool, ff_intel: bool) -> dict:
    started: dict[str, str] = {}

    def record(coro, *, name: str):
        started[name] = getattr(coro, "__qualname__", repr(coro))
        coro.close()
        return MagicMock()

    monkeypatch.setattr(app_main, "create_tracked_task", record)
    monkeypatch.setattr(app_main, "seed_data_if_empty", AsyncMock())
    monkeypatch.setattr(database_mod, "background_leader_renew_task", None)
    monkeypatch.setattr(config_mod, "THREAT_FEED_ENABLED", threat_feed)
    monkeypatch.setattr(config_mod, "FF_INTEL_ENABLED", ff_intel)
    for flag in ("OFFLINE_HEAVY_ENABLED", "WHITELIST_TRANCO_AUTO_REFRESH", "DOMAIN_BLOCKLIST_FEED_ENABLED",
                 "EDGE_POLICY_ENABLED", "SHADOW_IT_ENABLED", "DLP_ENABLED", "FF_CORRELATOR_ENABLED"):
        monkeypatch.setattr(config_mod, flag, False, raising=False)
    monkeypatch.setattr(config_mod, "should_start_inprocess_dlp_job_worker", lambda: False)
    monkeypatch.setattr(config_mod, "should_start_inprocess_dlp_tap_worker", lambda: False)
    await app_main._start_leader_background_workers()
    return started


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("threat_feed", "ff_intel"), [(True, False), (False, True), (True, True)], ids=["feed", "ff_intel", "both"]
)
async def test_leader_schedules_the_intel_sync_on_every_edition_with_intel(
    monkeypatch: pytest.MonkeyPatch, threat_feed: bool, ff_intel: bool
) -> None:
    started = await _start_leader_workers(monkeypatch, threat_feed=threat_feed, ff_intel=ff_intel)
    assert started.get("threat_feed") == "intel_sync_task", started
    # Leader only: the task is cancelled when this worker loses the leader lock.
    assert "threat_feed" in app_main._LEADER_BACKGROUND_TASK_NAMES


@pytest.mark.asyncio
async def test_no_intel_sync_when_intel_is_off(monkeypatch: pytest.MonkeyPatch) -> None:
    started = await _start_leader_workers(monkeypatch, threat_feed=False, ff_intel=False)
    assert "threat_feed" not in started


def test_intel_sync_task_is_not_started_outside_the_leader_path() -> None:
    assert "intel_sync_task" not in inspect.getsource(app_main.lifespan)


class _Leader:
    """Fake ``sleep_with_leader_check``: records each sleep, loses the lock after ``rounds``."""

    def __init__(self, rounds: int) -> None:
        self.rounds = rounds
        self.sleeps: list[float] = []

    async def __call__(self, seconds, check_interval_seconds: int = 5) -> bool:
        self.sleeps.append(float(seconds))
        if len(self.sleeps) > self.rounds:
            database_mod.background_leader = False
            return False
        return True


def _configure(monkeypatch: pytest.MonkeyPatch, *, interval: int = 3600, retry: int = 300, ttl: int = 172800) -> None:
    monkeypatch.setattr(config_mod, "THREAT_FEED_INTERVAL_SECONDS", interval)
    monkeypatch.setattr(config_mod, "INTEL_SYNC_RETRY_SECONDS", retry, raising=False)
    monkeypatch.setattr(config_mod, "THREAT_FEED_BLOCK_TTL_SECONDS", ttl)
    monkeypatch.setattr(config_mod, "THREAT_FEED_ENABLED", True)


@pytest.mark.asyncio
async def test_task_does_nothing_without_the_leader_lock(monkeypatch: pytest.MonkeyPatch) -> None:
    sched = _scheduler()
    _configure(monkeypatch)
    refresh = AsyncMock()
    monkeypatch.setattr(service, "refresh", refresh)
    monkeypatch.setattr(database_mod, "background_leader", False)
    await sched.intel_sync_task()
    refresh.assert_not_awaited()


@pytest.mark.asyncio
async def test_task_syncs_on_the_configured_interval_with_jitter(monkeypatch: pytest.MonkeyPatch) -> None:
    sched = _scheduler()
    _configure(monkeypatch, interval=3600)
    refresh = AsyncMock(return_value={"ok": True, "urls": 120})
    monkeypatch.setattr(service, "refresh", refresh)
    leader = _Leader(rounds=4)
    monkeypatch.setattr(database_mod, "sleep_with_leader_check", leader)
    monkeypatch.setattr(database_mod, "background_leader", True)
    await sched.intel_sync_task()
    assert refresh.await_count == 4
    first, *later = leader.sleeps
    assert 0 <= first <= 60, "the first sync runs soon after the leader starts"
    for s in later[:3]:
        assert 3600 <= s <= 3600 * 1.1, leader.sleeps
    assert len(set(later[:3])) > 1, "jitter: two leaders restarted together must not sync in lock-step"


@pytest.mark.asyncio
async def test_task_backs_off_on_failure_then_returns_to_the_interval(monkeypatch: pytest.MonkeyPatch) -> None:
    sched = _scheduler()
    _configure(monkeypatch, interval=3600, retry=300)
    results = [
        RuntimeError("feeds unreachable"),
        {"ok": True, "urls": 0, "errors": ["urlhaus: timeout"]},  # nothing fetched = failure
        {"ok": False, "reason": "intel_disabled"},
        {"ok": True, "urls": 0},
        {"ok": True, "urls": 0},
        {"ok": True, "urls": 50},
    ]
    refresh = AsyncMock(side_effect=results)
    monkeypatch.setattr(service, "refresh", refresh)
    leader = _Leader(rounds=len(results))
    monkeypatch.setattr(database_mod, "sleep_with_leader_check", leader)
    monkeypatch.setattr(database_mod, "background_leader", True)
    await sched.intel_sync_task()
    assert refresh.await_count == len(results)
    after = leader.sleeps[1:]
    bases = [300, 600, 1200, 2400, 3600, 3600]  # doubles from the retry delay, capped at the interval
    for got, base in zip(after, bases):
        assert base <= got <= base * 1.1, (after, bases)


def test_interval_never_lets_the_lists_expire(monkeypatch: pytest.MonkeyPatch) -> None:
    sched = _scheduler()
    # A misconfigured interval longer than the IOC TTL would let the lists lapse between syncs.
    _configure(monkeypatch, interval=7 * 86400, retry=300, ttl=172800)
    for failures in range(0, 12):
        assert sched.next_delay(failures, rand=lambda: 1.0) < 172800 / 2


# --- the alert can fire on its own ---------------------------------------------------------------


def _intel_mirror(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    mirror_dir = tmp_path / "mirror"
    mirror_dir.mkdir()
    monkeypatch.setattr(config_mod, "FF_INTEL_ENABLED", True)
    monkeypatch.setattr(config_mod, "THREAT_FEED_ENABLED", True)
    monkeypatch.setattr(config_mod, "INTEL_AIRGAP_MODE", True)
    monkeypatch.setattr(config_mod, "INTEL_MIRROR_DIR", str(mirror_dir))
    monkeypatch.setattr(config_mod, "INTEL_PUSH_BLOCKY", False)
    monkeypatch.setattr(config_mod, "THREAT_FEED_MAX_URLS", 100)
    monkeypatch.setattr(config_mod, "THREAT_FEED_BLOCK_TTL_SECONDS", 3600)
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    monkeypatch.setattr(service.threat_feed_worker, "cleanup_threat_feed_index_and_update_gauge", AsyncMock())
    return mirror_dir


def _last_sync_gauge() -> float:
    return intel_metrics.amastan_intel_last_sync_timestamp_seconds._value.get()


@pytest.mark.asyncio
async def test_metric_is_the_last_sync_time_not_an_age_snapshot(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    mirror_dir = _intel_mirror(monkeypatch, tmp_path)
    (mirror_dir / "urlhaus.txt").write_text("https://evil.ops06.test/a\n", encoding="utf-8")
    clock = SimpleNamespace(now=1_800_000_000.0)
    monkeypatch.setattr(service.time, "time", lambda: clock.now)

    out = await service.refresh()
    assert out["urls"] == 1
    assert _last_sync_gauge() == pytest.approx(1_800_000_000.0)

    # Two days on, the feeds bring nothing (all sources down): the last sync time must not move,
    # so `time() - last sync` grows and IntelFeedsStale fires.
    (mirror_dir / "urlhaus.txt").write_text("# nothing today\n", encoding="utf-8")
    clock.now += 2 * 86400
    await service.refresh()
    assert _last_sync_gauge() == pytest.approx(1_800_000_000.0)
    status = await service.get_status()
    assert status["sync_age_seconds"] == pytest.approx(2 * 86400)
    assert status["freshness"]["feeds"][0]["stale"] is True
    assert _last_sync_gauge() == pytest.approx(1_800_000_000.0), "a status read must not reset the alert"


@pytest.mark.asyncio
async def test_leader_restart_republishes_the_stored_last_sync(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """After a restart the gauge starts at 0; the leader loads the stored time before syncing."""
    sched = _scheduler()
    mirror_dir = _intel_mirror(monkeypatch, tmp_path)
    (mirror_dir / "urlhaus.txt").write_text("https://evil.ops06.test/b\n", encoding="utf-8")
    monkeypatch.setattr(service.time, "time", lambda: 1_800_000_500.0)
    await service.refresh()
    intel_metrics.amastan_intel_last_sync_timestamp_seconds.set(0)

    monkeypatch.setattr(database_mod, "background_leader", True)
    leader = _Leader(rounds=0)
    monkeypatch.setattr(database_mod, "sleep_with_leader_check", leader)
    await sched.intel_sync_task()
    assert _last_sync_gauge() == pytest.approx(1_800_000_500.0)


def _rule(name: str) -> dict:
    doc = yaml.safe_load(RULES.read_text(encoding="utf-8"))
    for group in doc["groups"]:
        for rule in group.get("rules", []):
            if rule.get("alert") == name:
                return rule
    raise AssertionError(f"{name} not in {RULES}")


def test_intel_feeds_stale_alert_reads_the_sync_time() -> None:
    rule = _rule("IntelFeedsStale")
    expr = " ".join(str(rule["expr"]).split())
    assert "time()" in expr and "amastan_intel_last_sync_timestamp_seconds" in expr, expr
    assert "amastan_intel_sync_age_seconds" not in expr, "an age snapshot never grows between syncs"
    assert "amastan_intel_sync_enabled" in expr, "must stay quiet on a box with intel off"


def test_intel_feeds_stale_alert_names_the_console_page_not_swg_admin() -> None:
    ann = _rule("IntelFeedsStale")["annotations"]
    text = f"{ann['summary']} {ann['description']}"
    assert "swg-admin" not in text
    assert "Advanced" in text and "Threat intel feeds" in text and "Update now" in text, text


def test_intel_feeds_stale_alert_ignores_a_box_that_never_synced() -> None:
    """Round 4: before the first sync the gauge is 0; `time() - 0` is not "more than 24h ago"."""
    expr = " ".join(str(_rule("IntelFeedsStale")["expr"]).split())
    assert "max(amastan_intel_last_sync_timestamp_seconds) > 0" in expr, expr


def test_a_never_synced_box_has_its_own_alert() -> None:
    rule = _rule("IntelFeedsNeverSynced")
    expr = " ".join(str(rule["expr"]).split())
    assert "max(amastan_intel_last_sync_timestamp_seconds) == 0" in expr, expr
    assert "amastan_intel_sync_enabled" in expr, "must stay quiet on a box with intel off"
    ann = rule["annotations"]
    text = f"{ann['summary']} {ann['description']}"
    assert "24h" not in ann["summary"] and "never" in ann["summary"].lower(), ann
    assert "swg-admin" not in text
    assert "Advanced" in text and "Threat intel feeds" in text and "Update now" in text, text


def test_console_labels_named_by_the_alert_exist() -> None:
    import json

    common = json.loads((ROOT / "admin-ui/src/i18n/locales/en-US/common.json").read_text(encoding="utf-8"))
    advanced = json.loads((ROOT / "admin-ui/src/i18n/locales/en-US/advanced.json").read_text(encoding="utf-8"))
    assert common["nav2"]["advanced"] == "Advanced"
    assert common["nav2"]["intel"] == "Threat intel feeds"
    assert advanced["intel"]["syncNow"] == "Update now"
