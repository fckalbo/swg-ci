"""LAB1-CONSOLE-SIGNIN-HANG (W6F): console sign-in is not starved by classify work.

Offline repro of the lab1 hang (``reports/lab1-signin-hang-analysis.md``), time scaled x0.05:
the default executor is 10 threads (Python ``min(32, cpu+4)`` on the 6-vCPU lab1), each lazy
Milvus connect blocks 10 s (scaled 0.5 s) and retries, and each grey-zone classify is cut by the
9.5 s pipeline timeout (scaled 0.475 s). Before the fix every cut classify left its connect thread
running and the next one started another; the bcrypt check of the sign-in then queued behind them.

Sign-in goes through the real ``POST /api/auth/login`` route (in-memory accounts, no Mongo/Redis).
"""

from __future__ import annotations

import asyncio
import threading
import time
import types
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import numpy as np
import pytest

from sidecar.app import blocking_crypto
from sidecar.app import classifier_ml as ml
from sidecar.app import config as config_mod
from sidecar.app import http_client_ip as client_ip_mod
from sidecar.app import main as app_main
from sidecar.tests.fake_admin_users import PASSWORD, account, session_env
from sidecar.tests.test_w6f_milvus_breaker import (
    FakeMilvus,
    cancel_milvus_background,
    profile_with_milvus,
    profile_without_milvus,
    reset_milvus_state,
)

SCALE = 0.05
PIPELINE_TIMEOUT = 9.5 * SCALE
SIGN_IN_BOUND = 1.5  # seconds; lab1 QA saw nothing back for 20-30 s
NGINX = "10.213.0.10"
_EMB = np.ones(384, dtype="float32")


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    reset_milvus_state(monkeypatch)
    monkeypatch.setattr(config_mod, "LAZY_MILVUS_INIT", True)
    monkeypatch.setattr(config_mod, "MILVUS_CONNECT_TIMEOUT_SECONDS", 2.0, raising=False)
    monkeypatch.setattr(config_mod, "MILVUS_BREAKER_COOLDOWN_SECONDS", 300.0, raising=False)
    e = session_env(monkeypatch, tmp_path, [account("admin", ["admin"])])
    # Resolved on every sign-in through the Admin UI (lab1 logged "did not resolve within 2 s").
    monkeypatch.setattr(config_mod, "ADMIN_UI_PROXY_HOSTS", "localhost", raising=False)
    monkeypatch.setattr(client_ip_mod, "_console_proxy_cache", {}, raising=False)
    return e


@pytest.fixture
async def small_default_pool():
    loop = asyncio.get_running_loop()
    pool = ThreadPoolExecutor(max_workers=10, thread_name_prefix="default-10")
    loop.set_default_executor(pool)
    yield pool
    pool.shutdown(wait=False, cancel_futures=True)


async def _sign_in(password: str = PASSWORD) -> httpx.Response:
    transport = httpx.ASGITransport(app=app_main.app, client=(NGINX, 50000))
    async with httpx.AsyncClient(transport=transport, base_url="http://sidecar") as client:
        return await client.post(
            "/api/auth/login",
            json={"username": "admin", "password": password},
            headers={"X-Forwarded-For": "192.0.2.10"},
        )


async def _grey_zone_burst(n: int = 12) -> None:
    """``n`` grey-zone classifies reaching Milvus, each cut like the real pipeline."""
    for _ in range(n):
        try:
            await asyncio.wait_for(ml.milvus_search_async(_EMB), timeout=PIPELINE_TIMEOUT)
        except (asyncio.TimeoutError, Exception):
            pass


async def _timed_sign_in(password: str = PASSWORD) -> tuple[httpx.Response, float]:
    t0 = time.monotonic()
    r = await asyncio.wait_for(_sign_in(password), timeout=SIGN_IN_BOUND)
    return r, time.monotonic() - t0


@pytest.mark.asyncio
async def test_lab1_repro_no_milvus_profile(monkeypatch, env, small_default_pool) -> None:
    """Community/Lite (lab1): grey-zone classify pending, no milvus container, sign-in stays fast."""
    profile_without_milvus(monkeypatch)
    fake = FakeMilvus(block=10 * SCALE)
    fake.install(monkeypatch, sleep_scale=SCALE)
    try:
        await _grey_zone_burst()
        assert fake.calls == [], "no connect on a profile that has no Milvus"
        r, took = await _timed_sign_in()
        assert r.status_code == 200, r.text
        assert took < SIGN_IN_BOUND
        bad, _ = await _timed_sign_in("not-the-password-9")
        assert bad.status_code == 401
    finally:
        fake.stop.set()
        await cancel_milvus_background()


@pytest.mark.asyncio
async def test_lab1_repro_milvus_expected_but_down(monkeypatch, env, small_default_pool) -> None:
    """HA with Milvus down: one short connect, breaker open, no pile-up, sign-in stays fast."""
    profile_with_milvus(monkeypatch)
    fake = FakeMilvus(block=10 * SCALE)
    fake.install(monkeypatch, sleep_scale=SCALE)
    try:
        await _grey_zone_burst()
        assert len(fake.calls) <= 1
        assert fake.max_in_flight <= 1
        r, took = await _timed_sign_in()
        assert r.status_code == 200, r.text
        assert took < SIGN_IN_BOUND
    finally:
        fake.stop.set()
        await cancel_milvus_background()


@pytest.mark.asyncio
async def test_console_resolve_not_queued_behind_a_full_default_pool(env, small_default_pool) -> None:
    """The lab1 warning "ADMIN_UI_PROXY_HOSTS ... did not resolve within 2 s" was a full pool."""
    stop = threading.Event()
    loop = asyncio.get_running_loop()
    hogs = [loop.run_in_executor(None, stop.wait, 5.0) for _ in range(10)]
    try:
        t0 = time.monotonic()
        peers = await client_ip_mod._console_proxy_peers()
        assert "127.0.0.1" in peers
        assert time.monotonic() - t0 < 1.0
    finally:
        stop.set()
        await asyncio.gather(*hogs)


@pytest.mark.asyncio
async def test_sign_in_isolated_from_any_default_pool_occupant(env, small_default_pool) -> None:
    """Bulkhead: whatever fills the default pool (Milvus, model load, page parse), sign-in works."""
    stop = threading.Event()
    loop = asyncio.get_running_loop()
    hogs = [loop.run_in_executor(None, stop.wait, 5.0) for _ in range(10)]
    try:
        r, took = await _timed_sign_in()
        assert r.status_code == 200, r.text
        assert took < SIGN_IN_BOUND
    finally:
        stop.set()
        await asyncio.gather(*hogs)


@pytest.mark.asyncio
async def test_busy_console_auth_says_so_instead_of_hanging(monkeypatch, env, small_default_pool) -> None:
    """If the sign-in's own pool cannot answer in time: a clear 503, never a silent hang."""
    stop = threading.Event()
    monkeypatch.setattr(config_mod, "CONSOLE_AUTH_TIMEOUT_SECONDS", 0.3, raising=False)

    def _stuck_checkpw(*_a, **_k):
        stop.wait(5.0)
        return False

    monkeypatch.setattr(blocking_crypto, "bcrypt", types.SimpleNamespace(checkpw=_stuck_checkpw, hashpw=None, gensalt=None))
    try:
        r, took = await _timed_sign_in()
        assert r.status_code == 503
        assert "busy" in r.json()["detail"].lower()
        assert r.headers.get("retry-after")
        assert took < SIGN_IN_BOUND
    finally:
        stop.set()
