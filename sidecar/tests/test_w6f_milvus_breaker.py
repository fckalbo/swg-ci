"""LAB1-CONSOLE-SIGNIN-HANG (W6F): Milvus never holds a request thread for long.

- Profile without Milvus (module ``ai-heavy`` off, compose profile ``mod-ai-heavy`` not started):
  the classify path never tries to connect; it says so at once (``not_installed``).
- Milvus expected but down: one short connect from a request path (``timeout=`` passed, no
  retry loop), then the breaker is open for the cool-down; one background task reconnects.
- Concurrent or abandoned (``wait_for``-cancelled) callers share that one connect: no pile-up.
- The 30-try loop stays for the eager start-up only.
- Health: no green "Milvus" where no Milvus is installed, nor while the breaker is open.

No network, no Milvus: ``connections`` / ``utility`` / ``Collection`` are fakes.
"""

from __future__ import annotations

import asyncio
import threading
import time
import types

import numpy as np
import pytest

from sidecar.app import classifier_ml as ml
from sidecar.app import config as config_mod
from sidecar.app import metrics_api as metrics_mod
from sidecar.app.modules import registry_loader

_STATE_DEFAULTS = (
    ("_milvus_open_until", 0.0),
    ("_milvus_last_error", None),
    ("_milvus_init_task", None),
    ("_milvus_reconnect_task", None),
)


def reset_milvus_state(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fresh per-test Milvus state (``raising=False``: the breaker fields are absent before the fix)."""
    monkeypatch.setattr(ml, "milvus_collection", None)
    for name, value in _STATE_DEFAULTS:
        monkeypatch.setattr(ml, name, value, raising=False)
    # Before the fix a module-level asyncio.Lock guards init; bind a fresh one to this test's loop.
    monkeypatch.setattr(ml, "_milvus_init_lock", asyncio.Lock(), raising=False)
    registry_loader.load_registry_raw.cache_clear()


async def cancel_milvus_background() -> None:
    """Stop the reconnect / init tasks this test started (they belong to this test's loop)."""
    for name in ("_milvus_reconnect_task", "_milvus_init_task"):
        task = getattr(ml, name, None)
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except BaseException:
                pass


def profile_without_milvus(monkeypatch: pytest.MonkeyPatch) -> None:
    """Community pack (lab1): ai-edge on, ai-heavy off, so no milvus container."""
    monkeypatch.setenv("SWG_LAYOUT", "lite")
    monkeypatch.setenv("SWG_PACK", "community")
    monkeypatch.delenv("SWG_MODULES_ENABLED", raising=False)
    registry_loader.load_registry_raw.cache_clear()


def profile_with_milvus(monkeypatch: pytest.MonkeyPatch) -> None:
    """HA layout defaults: ai-heavy on, Milvus expected."""
    monkeypatch.setenv("SWG_LAYOUT", "ha")
    monkeypatch.delenv("SWG_PACK", raising=False)
    monkeypatch.delenv("SWG_MODULES_ENABLED", raising=False)
    registry_loader.load_registry_raw.cache_clear()


class FakeMilvus:
    """``connections.connect`` that blocks ``block`` seconds then fails (or succeeds once told to)."""

    def __init__(self, block: float = 0.0) -> None:
        self.block = block
        self.stop = threading.Event()
        self.calls: list[dict] = []
        self.ok = False
        self.in_flight = 0
        self.max_in_flight = 0
        self.sleeps: list[float] = []
        self._lock = threading.Lock()

    def connect(self, *_a, **kwargs):
        with self._lock:
            self.calls.append(dict(kwargs))
            self.in_flight += 1
            self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            if self.block:
                self.stop.wait(self.block)
            if not self.ok:
                raise RuntimeError("milvus:19530 unreachable")
            return None
        finally:
            with self._lock:
                self.in_flight -= 1

    def install(self, monkeypatch: pytest.MonkeyPatch, *, sleep_scale: float = 0.0) -> None:
        monkeypatch.setattr(ml, "connections", types.SimpleNamespace(connect=self.connect))

        def _sleep(seconds: float) -> None:
            self.sleeps.append(seconds)
            if sleep_scale:
                self.stop.wait(seconds * sleep_scale)

        # Same clock, scaled retry sleeps (the pre-fix loop sleeps 2 s between 30 tries).
        monkeypatch.setattr(
            ml,
            "time",
            types.SimpleNamespace(
                sleep=_sleep, monotonic=time.monotonic, time=time.time, perf_counter=time.perf_counter
            ),
        )

        class _Coll:
            schema = types.SimpleNamespace(fields=[types.SimpleNamespace(name="tenant_id")])
            num_entities = 0

            def __init__(self, *_a, **_k) -> None:
                pass

            def create_index(self, *_a, **_k) -> None:
                return None

            def load(self) -> None:
                return None

        monkeypatch.setattr(ml, "Collection", _Coll)
        monkeypatch.setattr(ml, "CollectionSchema", lambda *a, **k: None)
        monkeypatch.setattr(ml, "FieldSchema", lambda *a, **k: None)
        monkeypatch.setattr(
            ml, "utility", types.SimpleNamespace(has_collection=lambda _n: True, drop_collection=lambda _n: None)
        )


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch):
    reset_milvus_state(monkeypatch)
    monkeypatch.setattr(config_mod, "LAZY_MILVUS_INIT", True)
    monkeypatch.setattr(config_mod, "MILVUS_CONNECT_TIMEOUT_SECONDS", 2.0, raising=False)
    monkeypatch.setattr(config_mod, "MILVUS_BREAKER_COOLDOWN_SECONDS", 300.0, raising=False)
    yield
    registry_loader.load_registry_raw.cache_clear()


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch):
    f = FakeMilvus()
    f.install(monkeypatch)
    yield f
    f.stop.set()


_EMB = np.ones(384, dtype="float32")


@pytest.mark.asyncio
async def test_profile_without_milvus_never_connects(monkeypatch: pytest.MonkeyPatch, fake: FakeMilvus) -> None:
    profile_without_milvus(monkeypatch)
    assert ml.milvus_installed() is False
    for _ in range(5):
        t0 = time.monotonic()
        with pytest.raises(ml.MilvusUnavailableError) as exc:
            await ml.ensure_milvus()
        assert exc.value.reason == "not_installed"
        assert time.monotonic() - t0 < 0.1
    assert fake.calls == []
    assert ml._milvus_reconnect_task is None  # nothing to reconnect to on this profile


@pytest.mark.asyncio
async def test_expected_milvus_down_one_short_attempt_then_breaker(
    monkeypatch: pytest.MonkeyPatch, fake: FakeMilvus
) -> None:
    profile_with_milvus(monkeypatch)
    assert ml.milvus_installed() is True
    with pytest.raises(ml.MilvusUnavailableError) as first:
        await ml.ensure_milvus()
    assert first.value.reason == "connect_failed"
    assert len(fake.calls) == 1
    assert fake.calls[0].get("timeout") == 2.0  # one short attempt, not pymilvus' 10 s default
    assert fake.sleeps == []  # no retry loop on a request path

    reconnect = ml._milvus_reconnect_task
    assert reconnect is not None and not reconnect.done()
    for _ in range(10):
        t0 = time.monotonic()
        with pytest.raises(ml.MilvusUnavailableError) as again:
            await ml.ensure_milvus()
        assert again.value.reason == "breaker_open"
        assert time.monotonic() - t0 < 0.1
    assert len(fake.calls) == 1  # skipped for the cool-down
    assert ml._milvus_reconnect_task is reconnect  # a single background reconnect
    assert ml.milvus_unavailable_reason() == "breaker_open"
    await cancel_milvus_background()


@pytest.mark.asyncio
async def test_background_reconnect_closes_the_breaker(monkeypatch: pytest.MonkeyPatch, fake: FakeMilvus) -> None:
    profile_with_milvus(monkeypatch)
    monkeypatch.setattr(config_mod, "MILVUS_BREAKER_COOLDOWN_SECONDS", 0.1, raising=False)
    with pytest.raises(ml.MilvusUnavailableError):
        await ml.ensure_milvus()
    assert len(fake.calls) == 1
    # Second background try fails too (breaker stays open, same single task), third succeeds.
    await asyncio.sleep(0.15)  # background tries at ~0.1 s and ~0.2 s
    assert len(fake.calls) == 2
    assert ml.milvus_collection is None
    fake.ok = True
    for _ in range(50):
        if ml.milvus_collection is not None:
            break
        await asyncio.sleep(0.02)
    assert ml.milvus_collection is not None
    assert len(fake.calls) == 3
    assert ml.milvus_unavailable_reason() is None
    await ml.ensure_milvus()  # closed: no raise, no new connect
    assert len(fake.calls) == 3
    await asyncio.sleep(0)
    assert ml._milvus_reconnect_task is None or ml._milvus_reconnect_task.done()


@pytest.mark.asyncio
async def test_cold_milvus_is_used_within_seconds_not_a_cooldown(
    monkeypatch: pytest.MonkeyPatch, fake: FakeMilvus
) -> None:
    """Review P3: HA Milvus still starting (ready at t=3 s) is used at ~t=3-5 s, not t=60 s.

    Fake clock: the reconnect sleeps advance it; the connect succeeds once it reads >= 3 s.
    """
    profile_with_milvus(monkeypatch)
    monkeypatch.setattr(config_mod, "MILVUS_BREAKER_COOLDOWN_SECONDS", 60.0, raising=False)
    clock = [1000.0]
    delays: list[float] = []
    monkeypatch.setattr(ml.time, "monotonic", lambda: clock[0])

    async def _fake_sleep(seconds: float) -> None:
        delays.append(seconds)
        clock[0] += seconds
        await asyncio.sleep(0)

    monkeypatch.setattr(ml, "_milvus_sleep", _fake_sleep, raising=False)
    real_connect = fake.connect

    def _ready_from_t3(*a, **k):
        fake.ok = clock[0] - 1000.0 >= 3.0
        return real_connect(*a, **k)

    monkeypatch.setattr(ml, "connections", types.SimpleNamespace(connect=_ready_from_t3))

    with pytest.raises(ml.MilvusUnavailableError):
        await ml.ensure_milvus()  # t=0: not ready, breaker opens
    reconnect = ml._milvus_reconnect_task
    for _ in range(300):
        if ml.milvus_collection is not None:
            break
        assert ml._milvus_reconnect_task is reconnect  # still the single background task
        await asyncio.sleep(0.01)
    assert ml.milvus_collection is not None
    assert 3.0 <= clock[0] - 1000.0 <= 5.0
    assert all(d <= 60.0 for d in delays)
    assert fake.max_in_flight == 1
    await ml.ensure_milvus()  # closed now
    await cancel_milvus_background()


@pytest.mark.asyncio
async def test_concurrent_and_abandoned_callers_share_one_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    """The lab1 pile-up: each grey-zone URL cut by the 9.5 s pipeline started another connect."""
    profile_with_milvus(monkeypatch)
    fake = FakeMilvus(block=0.3)
    fake.install(monkeypatch, sleep_scale=0.05)
    try:
        results = await asyncio.gather(
            *[asyncio.wait_for(ml.milvus_search_async(_EMB), timeout=0.1) for _ in range(12)],
            return_exceptions=True,
        )
        assert all(isinstance(r, (asyncio.TimeoutError, ml.MilvusUnavailableError)) for r in results)
        for _ in range(12):
            try:
                await asyncio.wait_for(ml.milvus_search_async(_EMB), timeout=0.1)
            except (asyncio.TimeoutError, ml.MilvusUnavailableError):
                pass
        await asyncio.sleep(0.4)
        assert len(fake.calls) == 1
        assert fake.max_in_flight == 1
    finally:
        fake.stop.set()
        await cancel_milvus_background()


@pytest.mark.asyncio
async def test_eager_startup_keeps_its_retry_loop(monkeypatch: pytest.MonkeyPatch, fake: FakeMilvus) -> None:
    profile_with_milvus(monkeypatch)
    real_connect = fake.connect
    seen = {"n": 0}

    def _third_time_lucky(*a, **k):
        seen["n"] += 1
        fake.ok = seen["n"] >= 3
        return real_connect(*a, **k)

    monkeypatch.setattr(ml, "connections", types.SimpleNamespace(connect=_third_time_lucky))
    await ml.init_milvus()
    assert len(fake.calls) == 3
    assert fake.sleeps == [2, 2]
    assert ml.milvus_collection is not None


@pytest.mark.asyncio
async def test_eager_startup_skips_a_profile_without_milvus(monkeypatch: pytest.MonkeyPatch, fake: FakeMilvus) -> None:
    profile_without_milvus(monkeypatch)
    await ml.init_milvus()
    assert fake.calls == []
    assert ml.milvus_collection is None


# ---------- health honesty ----------


@pytest.mark.asyncio
async def test_milvus_health_not_green_without_milvus(monkeypatch: pytest.MonkeyPatch) -> None:
    """lab1: no milvus container, lazy handle never connected -> was "healthy lazy_init_deferred"."""
    profile_without_milvus(monkeypatch)
    ok, msg = await metrics_mod._milvus_healthy()
    assert ok is False
    assert "not installed" in msg


@pytest.mark.asyncio
async def test_milvus_health_unhealthy_while_breaker_open(monkeypatch: pytest.MonkeyPatch, fake: FakeMilvus) -> None:
    profile_with_milvus(monkeypatch)
    with pytest.raises(ml.MilvusUnavailableError):
        await ml.ensure_milvus()
    ok, msg = await metrics_mod._milvus_healthy()
    assert ok is False
    assert "unreachable" in msg or "breaker" in msg
    await cancel_milvus_background()


@pytest.mark.asyncio
async def test_milvus_health_not_green_before_first_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    """Review P3: ai-heavy on, nothing loaded yet -> not healthy; the System row reads unknown."""
    from sidecar.tests.test_health_edition_modules import _all_http_ok, _patch_datastore, _patch_extras, _user

    profile_with_milvus(monkeypatch)
    ok, msg = await metrics_mod._milvus_healthy()
    assert ok is False
    assert "not connected yet" in msg

    real_probe = metrics_mod._milvus_healthy
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    _all_http_ok(monkeypatch)
    _patch_datastore(monkeypatch)
    _patch_extras(monkeypatch)
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", real_probe)
    body = await metrics_mod.dashboard_system_health(_user())
    row = {c["id"]: c for c in body["components"]}["milvus"]
    assert row["status"] == "unknown"
    assert "not connected yet" in row["detail"]


@pytest.mark.asyncio
async def test_milvus_health_reads_the_live_handle(monkeypatch: pytest.MonkeyPatch) -> None:
    """The ``classifier`` facade holds an import-time copy (None); health must read classifier_ml."""
    profile_with_milvus(monkeypatch)
    monkeypatch.setattr(ml, "milvus_collection", types.SimpleNamespace(num_entities=7))
    ok, msg = await metrics_mod._milvus_healthy()
    assert ok is True and msg == "ok"


@pytest.mark.asyncio
async def test_system_health_row_says_not_installed_on_community(monkeypatch: pytest.MonkeyPatch) -> None:
    """lab1 evidence: "Milvus healthy 0.09 ms" with no milvus container (Community pack)."""
    from sidecar.tests.test_health_edition_modules import _all_http_ok, _patch_datastore, _patch_extras, _user

    profile_without_milvus(monkeypatch)
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    _all_http_ok(monkeypatch)
    _patch_datastore(monkeypatch)  # _milvus_healthy -> (True, "ok"): the row must not even probe
    _patch_extras(monkeypatch)
    body = await metrics_mod.dashboard_system_health(_user())
    row = {c["id"]: c for c in body["components"]}["milvus"]
    assert row["status"] == "not_in_edition"
    assert "not installed" in row["detail"].lower()


@pytest.mark.asyncio
async def test_system_health_row_still_probes_where_milvus_ships(monkeypatch: pytest.MonkeyPatch) -> None:
    from unittest.mock import AsyncMock

    from sidecar.tests.test_health_edition_modules import _all_http_ok, _patch_datastore, _patch_extras, _user

    profile_with_milvus(monkeypatch)
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    _all_http_ok(monkeypatch)
    _patch_datastore(monkeypatch)
    _patch_extras(monkeypatch)
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(False, "unavailable (breaker_open)")))
    body = await metrics_mod.dashboard_system_health(_user())
    row = {c["id"]: c for c in body["components"]}["milvus"]
    assert row["status"] == "unhealthy"
