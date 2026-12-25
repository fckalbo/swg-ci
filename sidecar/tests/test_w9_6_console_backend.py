"""W9-6 phase 2, part A (briefs ``w9-6-console.md`` and ``w9-6-console-probe-honesty.md``).

* F1: ``effective_modules_snapshot`` shows ``obs_full`` as ``off_by_choice`` once the switch is on and
  applied, so the console's ``isModuleOn('obs_full')`` (``GET /admin/edition``) hides the Loki log
  store. On but not applied: the honest state, never "off".
* F2: the Logs API and the notification links follow the switch. Switch on and the service gone: a
  clear "off by your choice" answer, no Loki query, no Grafana link, never a 502/503 or "down".

CTO RULING W9-6 PROBE HONESTY (round 2):
* "Off by choice" = the switch is on AND the absence is confirmed: connection refused, or the compose
  name does not resolve (NXDOMAIN). A timeout, a DNS server failure, TLS/HTTP errors or anything else
  is "not answering" (attention). With the switch off, any absence is "down". Running is never hidden.
  Health's phase-1 row rule (``metrics_api._own_monitoring_row``) is unchanged (``test_w9_6_switch.py``).
* ``/admin/edition`` never waits on probes: a ~30 s cache refreshed off the request path, one refresh
  at a time; the switch read is bounded by the Redis budget (``CircuitBreaker.REDIS_TIMEOUT_SECONDS``);
  the response carries the probe age; a stale or never-filled cache never yields "off by choice".

CTO RULING W9-6 Q-APPLIED (round 3): GET/PUT /admin/monitoring/own use the same strict rule. A
service is gone only on a confirmed absence; a timeout or any other error gives ``applied: false``
and the name in ``not_answering`` (the field ``obs_full.not_answering`` and the console's
``ownMonitoringView.js`` read). ``still_running`` keeps its meaning (it answered). Each answer comes
from a fresh probe, never the view cache. Health keeps its phase-1 rule.

Fail-safe (W9 lead ruling, round 1): a switch read error falls back to the deploy seed; a running
service is never hidden.
"""

from __future__ import annotations

import asyncio
import socket
import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from sidecar.app import admin_audit_chain, classifier, logs_api, own_monitoring
from sidecar.app import main as app_main
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.auth import Identity
from sidecar.app.modules import effective as effective_mod
from sidecar.app.modules import registry_loader
from sidecar.app.notifications import query as query_mod
from sidecar.tests.fake_admin_users import account, cookie_header, login, session_env
from sidecar.tests.test_w9_2_metrics_push import FakeCollection
from sidecar.tests.test_w9_6_switch import MONITORING_SET, ROUTE, _health_env

REPO = Path(__file__).resolve().parents[2]
OFF_WORDS = "off by your choice"
RUNNING = "running"
ABSENT = "absent"
NOT_ANSWERING = "not_answering"


def _user(role: str = "superadmin") -> Identity:
    return Identity(tenant_id="global", user_id="alice", claims={}, roles=[role])


@pytest.fixture(autouse=True)
def _clean_state():
    reset = getattr(own_monitoring, "_reset_probe_cache", lambda: None)  # round 2 adds the cache
    registry_loader.load_registry_raw.cache_clear()
    reset()
    yield
    reset()
    registry_loader.load_registry_raw.cache_clear()


def _probes(monkeypatch: pytest.MonkeyPatch, *, grafana: str, loki: str, age: float = 0.0) -> list[int]:
    """Fill the probe cache as a refresh ``age`` seconds ago would have; no real refresh runs."""
    own_monitoring._probe_cache["states"] = {"grafana_ha": grafana, "loki": loki}
    own_monitoring._probe_cache["at"] = time.monotonic() - age
    kicks: list[int] = []
    monkeypatch.setattr(own_monitoring, "_kick_probe_refresh", lambda: kicks.append(1))
    return kicks


GONE = {"grafana": ABSENT, "loki": ABSENT}
UP = {"grafana": RUNNING, "loki": RUNNING}


class _NoLoki:
    """``classifier.http_client`` stand-in: any Loki call is a test failure."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    async def get(self, url, *_a, **_k):
        self.calls.append(str(url))
        raise AssertionError(f"Loki queried while off by choice: {url}")

    async def post(self, url, *_a, **_k):
        self.calls.append(str(url))
        raise AssertionError(f"Loki called while off by choice: {url}")


def _broken_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    class Broken(FakeCollection):
        async def find_one(self, *_a, **_k):
            raise RuntimeError("mongo down")

    monkeypatch.setattr(database_mod, "authenticated_collection", lambda name: Broken())


def _licence(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Mgr:
        async def get_context(self):
            return MagicMock()

    monkeypatch.setattr(effective_mod, "LicenseManager", _Mgr)
    monkeypatch.setattr(effective_mod, "effective_enabled_features", lambda _ctx: set())


async def _snapshot(monkeypatch: pytest.MonkeyPatch) -> dict:
    _licence(monkeypatch)
    return await effective_mod.effective_modules_snapshot()


async def _obs_full(monkeypatch: pytest.MonkeyPatch) -> dict:
    return (await _snapshot(monkeypatch))["modules"]["obs_full"]


async def _edition(monkeypatch: pytest.MonkeyPatch) -> dict:
    from sidecar.app import effective_config
    from sidecar.app.dlp import evidence_store
    from sidecar.app.licensing import entitlements, manager

    _licence(monkeypatch)
    monkeypatch.setattr(manager, "LicenseManager", effective_mod.LicenseManager)
    monkeypatch.setattr(entitlements, "effective_max_users", lambda _ctx: 25)
    monkeypatch.setattr(evidence_store, "evidence_store_configured", lambda: False)
    return await effective_config.edition(principal=_user("auditor"))


# --- round 2, item 1: the probe classifier, on real sockets (127.0.0.1 only) ------------------------


async def _serve(handler) -> tuple[asyncio.AbstractServer, int]:
    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


async def _probe(url: str) -> str:
    async with httpx.AsyncClient() as client:
        return await own_monitoring.probe_state(client, url)


def _closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _resolver(monkeypatch: pytest.MonkeyPatch, errno: int, text: str) -> list[str]:
    real = socket.getaddrinfo
    calls: list[str] = []

    def fake(host, *a, **k):
        name = host.decode() if isinstance(host, bytes) else host  # anyio passes the IDNA bytes
        if name in ("grafana_ha", "loki"):
            calls.append(name)
            raise socket.gaierror(errno, text)
        return real(host, *a, **k)

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    return calls


@pytest.mark.asyncio
async def test_r2_switch_on_and_hung_is_not_answering(monkeypatch: pytest.MonkeyPatch) -> None:
    async def hang(reader, writer):
        await asyncio.sleep(5)

    server, port = await _serve(hang)
    monkeypatch.setattr(own_monitoring, "PROBE_TIMEOUT_S", 0.3)
    try:
        state = await _probe(f"http://127.0.0.1:{port}/api/health")
    finally:
        server.close()
    assert state == NOT_ANSWERING
    assert own_monitoring.view_state(True, state) == "not_answering"
    assert own_monitoring.view_state(False, state) == "not_answering"


@pytest.mark.asyncio
async def test_r2_refused_is_off_by_choice_only_with_the_switch_on() -> None:
    state = await _probe(f"http://127.0.0.1:{_closed_port()}/ready")
    assert state == ABSENT
    assert own_monitoring.view_state(True, state) == "off_by_choice"
    assert own_monitoring.view_state(False, state) == "down"


@pytest.mark.asyncio
async def test_r2_nxdomain_is_off_by_choice_only_with_the_switch_on(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _resolver(monkeypatch, socket.EAI_NONAME, "Name or service not known")
    state = await _probe("http://grafana_ha:3000/api/health")
    assert calls == ["grafana_ha"], "the patched resolver was not used"
    assert state == ABSENT
    assert own_monitoring.view_state(True, state) == "off_by_choice"
    # NXDOMAIN also means a crashed or exited container: never "removed on purpose" by itself.
    assert own_monitoring.view_state(False, state) == "down"


@pytest.mark.asyncio
async def test_r2_dns_server_failure_is_not_answering(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _resolver(monkeypatch, socket.EAI_AGAIN, "Temporary failure in name resolution")
    state = await _probe("http://loki:3100/ready")
    assert calls == ["loki"], "the patched resolver was not used"
    assert state == NOT_ANSWERING
    assert own_monitoring.view_state(True, state) == "not_answering"


@pytest.mark.asyncio
async def test_r2_running_is_shown_with_the_switch_on_or_off() -> None:
    async def answer(reader, writer):
        await reader.read(1024)
        writer.write(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        await writer.drain()
        writer.close()

    server, port = await _serve(answer)
    try:
        state = await _probe(f"http://127.0.0.1:{port}/ready")
    finally:
        server.close()
    assert state == RUNNING  # any HTTP answer, 503 included
    assert own_monitoring.view_state(True, state) == "running"
    assert own_monitoring.view_state(False, state) == "running"


@pytest.mark.asyncio
async def test_r2_other_errors_are_not_answering(monkeypatch: pytest.MonkeyPatch) -> None:
    for exc in (httpx.ConnectError("tls: bad certificate"), httpx.ReadTimeout("slow"), RuntimeError("bug")):

        class Client:
            async def get(self, *_a, _exc=exc, **_k):
                raise _exc

        assert await own_monitoring.probe_state(Client(), "http://grafana_ha:3000/api/health") == NOT_ANSWERING
    # A stale or never-filled cache (no state) is "not verified", never "off by choice".
    assert own_monitoring.view_state(True, None) == "not_verified"


@pytest.mark.asyncio
async def test_r2_health_keeps_its_phase_1_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    """The split: Health still reads any connection error as gone (its rows are unchanged)."""
    from sidecar.app import metrics_api

    from sidecar.tests.test_w9_6_switch import GONE as HEALTH_GONE

    _health_env(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": True}, stopped=HEALTH_GONE)
    body = await metrics_api.dashboard_system_health(_user("auditor"))
    by_id = {c["id"]: c for c in body["components"]}
    assert by_id["loki"]["detail"] == "off_by_choice" and by_id["grafana"]["detail"] == "off_by_choice"


@pytest.mark.asyncio
async def test_r2_a_hung_leftover_is_never_off_by_choice_end_to_end(monkeypatch: pytest.MonkeyPatch) -> None:
    """Switch on, both services hung (they time out): F1 and F2 never say "off by your choice"."""
    _health_env(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": True})
    _HungClient.calls = []
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **k: _HungClient(0.05))
    for _ in range(2):  # the second pass sees whatever the first one measured
        meta = await _obs_full(monkeypatch)
        services = await logs_api.logs_allowed_services(_principal=_user())
        refresh = getattr(own_monitoring, "_probe_refresh", None)
        if refresh is not None:
            await refresh
    assert meta["state"] == "on", meta
    assert services["obs_full"] is True and "detail" not in services, services
    assert await own_monitoring.off_by_choice("loki") is False
    assert await own_monitoring.off_by_choice("grafana_ha") is False


# --- round 2, item 2: cache, budget, age, one refresh at a time --------------------------------------


@pytest.mark.asyncio
async def test_r2_never_filled_cache_is_not_verified_and_starts_one_refresh(monkeypatch: pytest.MonkeyPatch) -> None:
    _health_env(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": True})
    kicks: list[int] = []
    monkeypatch.setattr(own_monitoring, "_kick_probe_refresh", lambda: kicks.append(1))
    meta = await _obs_full(monkeypatch)
    assert meta["state"] == "on" and meta["reason"] == "own_monitoring_not_verified", meta
    assert meta["own_monitoring"]["stale"] is True and meta["own_monitoring"]["probe_age_s"] is None, meta
    assert kicks == [1]


@pytest.mark.asyncio
async def test_r2_stale_cache_never_yields_off_by_choice(monkeypatch: pytest.MonkeyPatch) -> None:
    _health_env(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": True})
    kicks = _probes(monkeypatch, **GONE, age=2 * own_monitoring.PROBE_CACHE_TTL_S + 1)
    meta = await _obs_full(monkeypatch)
    assert meta["state"] == "on" and meta["reason"] == "own_monitoring_not_verified", meta
    assert meta["own_monitoring"]["stale"] is True, meta
    assert kicks, "a stale cache starts a refresh"
    assert await own_monitoring.off_by_choice("loki") is False
    assert await own_monitoring.off_by_choice("grafana_ha") is False


@pytest.mark.asyncio
async def test_r2_fresh_cache_is_used_without_a_refresh(monkeypatch: pytest.MonkeyPatch) -> None:
    _health_env(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": True})
    kicks = _probes(monkeypatch, **GONE, age=5.0)
    snap = await _snapshot(monkeypatch)
    assert snap["modules"]["obs_full"]["state"] == "off_by_choice"
    probe = snap["own_monitoring_probe"]
    assert probe["stale"] is False and 4.0 <= probe["probe_age_s"] <= 6.0, probe
    assert probe["ttl_s"] == own_monitoring.PROBE_CACHE_TTL_S
    assert not kicks
    # Older than the TTL but not stale: still used, and one refresh starts.
    kicks = _probes(monkeypatch, **GONE, age=own_monitoring.PROBE_CACHE_TTL_S + 1)
    assert (await _obs_full(monkeypatch))["state"] == "off_by_choice"
    assert kicks == [1]


@pytest.mark.asyncio
async def test_r2_edition_carries_the_probe_age(monkeypatch: pytest.MonkeyPatch) -> None:
    _health_env(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": True})
    _probes(monkeypatch, **GONE, age=3.0)
    body = await _edition(monkeypatch)
    assert body["modules"]["obs_full"] is False
    probe = body["own_monitoring_probe"]
    assert probe["stale"] is False and 2.0 <= probe["probe_age_s"] <= 4.0, probe
    # Switch off: no probe, no age.
    _health_env(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": False})
    body = await _edition(monkeypatch)
    assert body["modules"]["obs_full"] is True and body["own_monitoring_probe"] is None


class _HungClient:
    """Each probe hangs ``delay`` seconds, then times out (as a hung leftover would)."""

    calls: list[str] = []

    def __init__(self, delay: float) -> None:
        self.delay = delay

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return None

    async def get(self, url, *_a, **_k):
        _HungClient.calls.append(str(url))
        await asyncio.sleep(self.delay)
        raise httpx.ReadTimeout("hung")


@pytest.mark.asyncio
async def test_r2_edition_never_waits_on_a_hung_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    _health_env(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": True})
    _HungClient.calls = []
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **k: _HungClient(1.0))
    t0 = time.monotonic()
    body = await _edition(monkeypatch)
    assert time.monotonic() - t0 < 0.3, "the edition waited on the probes"
    assert body["modules"]["obs_full"] is True  # not verified yet: shown
    await own_monitoring._probe_refresh  # the background refresh finishes on its own
    meta = await _obs_full(monkeypatch)
    assert meta["reason"] == "own_monitoring_not_answering", meta
    assert meta["not_answering"] == ["grafana_ha", "loki"], meta


@pytest.mark.asyncio
async def test_r2_one_refresh_at_a_time(monkeypatch: pytest.MonkeyPatch) -> None:
    _HungClient.calls = []
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **k: _HungClient(0.3))
    for _ in range(50):
        own_monitoring.cached_probes()
    await asyncio.sleep(0)
    first = own_monitoring._probe_refresh
    await first
    assert len(_HungClient.calls) == 2, _HungClient.calls  # one refresh: one probe per service
    for _ in range(50):
        own_monitoring.cached_probes()  # fresh now: no new refresh
    assert own_monitoring._probe_refresh is first
    assert own_monitoring._probe_cache["states"] == {"grafana_ha": NOT_ANSWERING, "loki": NOT_ANSWERING}


@pytest.mark.asyncio
async def test_r2_switch_read_is_bounded_by_the_redis_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.redis_call import circuit_breaker

    assert own_monitoring.view_switch_budget_s() == circuit_breaker.REDIS_TIMEOUT_SECONDS == 0.5
    _health_env(monkeypatch, layout="ha", pack=None, seed="1", doc=None)

    class Slow(FakeCollection):
        async def find_one(self, *_a, **_k):
            await asyncio.sleep(3)

    monkeypatch.setattr(database_mod, "authenticated_collection", lambda name: Slow())
    _probes(monkeypatch, **GONE)
    monkeypatch.setattr(circuit_breaker, "REDIS_TIMEOUT_SECONDS", 0.1)
    t0 = time.monotonic()
    meta = await _obs_full(monkeypatch)
    assert time.monotonic() - t0 < 0.5, "the switch read was not bounded"
    assert meta["state"] == "off_by_choice", meta  # the seed after the bounded read failed


def test_r2_refresh_only_from_control_routes() -> None:
    """Never started from a data-plane request: the only callers sit in control routers."""
    import re

    from sidecar.app import main as app_main

    app = REPO / "sidecar" / "app"
    callers = sorted(
        str(p.relative_to(app))
        for p in app.rglob("*.py")
        if re.search(r"\b(cached_probes|monitoring_view|off_by_choice|effective_modules_snapshot)\(", p.read_text())
        and p.name != "own_monitoring.py"
    )
    assert callers == [
        "effective_config.py",
        "licensing/routes.py",
        "logs_api.py",
        "modules/effective.py",
        "notifications/query.py",
    ], callers
    groups = {id(r): g for g, r in app_main.ROUTER_GROUPS}
    from sidecar.app import effective_config
    from sidecar.app.licensing import routes as licensing_routes
    from sidecar.app.notifications import routes as notifications_routes

    for router in (effective_config.router, licensing_routes.router, logs_api.router, notifications_routes.router):
        assert groups.get(id(router)) == "control", router


# --- F1: effective_modules_snapshot ----------------------------------------------------------------


@pytest.mark.asyncio
async def test_f1_obs_full_is_off_by_choice_once_applied(monkeypatch: pytest.MonkeyPatch) -> None:
    _health_env(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": True})
    _probes(monkeypatch, **GONE)
    meta = await _obs_full(monkeypatch)
    assert meta["state"] == "off_by_choice", meta
    assert meta["reason"] == "own_monitoring", meta


@pytest.mark.asyncio
async def test_f1_edition_hides_the_log_store_once_applied(monkeypatch: pytest.MonkeyPatch) -> None:
    """``GET /admin/edition`` is what ``isModuleOn`` reads (EditionContext.jsx)."""
    _health_env(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": True})
    _probes(monkeypatch, **GONE)
    body = await _edition(monkeypatch)
    assert body["modules"]["obs_full"] is False, body["modules"]


@pytest.mark.asyncio
async def test_f1_switch_on_but_not_applied_is_never_off(monkeypatch: pytest.MonkeyPatch) -> None:
    _health_env(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": True})
    _probes(monkeypatch, **UP)
    meta = await _obs_full(monkeypatch)
    assert meta["state"] == "on", meta
    assert meta["reason"] == "own_monitoring_not_applied", meta
    assert meta["still_running"] == ["grafana_ha", "loki"], meta
    # Loki gone, Grafana still answers: not applied yet, still "on".
    _health_env(monkeypatch, layout="ha", pack=None, seed="1", doc=None)
    _probes(monkeypatch, grafana=RUNNING, loki=ABSENT)
    meta = await _obs_full(monkeypatch)
    assert meta["state"] == "on" and meta["still_running"] == ["grafana_ha"], meta
    # Loki gone, Grafana hung: not answering, still "on" (round 2: a timeout is never off by choice).
    _probes(monkeypatch, grafana=NOT_ANSWERING, loki=ABSENT)
    meta = await _obs_full(monkeypatch)
    assert meta["state"] == "on" and meta["reason"] == "own_monitoring_not_answering", meta
    assert meta["not_answering"] == ["grafana_ha"], meta


@pytest.mark.asyncio
async def test_f1_switch_off_changes_nothing_and_probes_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    urls = _health_env(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": False})
    kicks = _probes(monkeypatch, **GONE)
    meta = await _obs_full(monkeypatch)
    assert meta["state"] == "on" and meta["reason"] == "enabled", meta
    assert "still_running" not in meta and "own_monitoring" not in meta
    assert not urls and not kicks, (urls, kicks)


@pytest.mark.asyncio
async def test_f1_edition_without_the_set_keeps_its_state(monkeypatch: pytest.MonkeyPatch) -> None:
    """D9: the switch never pretends to stop what the edition does not run."""
    urls = _health_env(monkeypatch, layout="lite", pack="community", seed=None, doc={"on": True})
    kicks = _probes(monkeypatch, **GONE)
    meta = await _obs_full(monkeypatch)
    assert meta["state"] == "not_in_layout", meta
    assert not urls and not kicks, (urls, kicks)


@pytest.mark.asyncio
async def test_f1_fail_safe_on_read_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    # Switch unreadable, no seed, set gone: no choice was read, so never "off by your choice".
    _health_env(monkeypatch, layout="ha", pack=None, seed=None, doc=None)
    _broken_switch(monkeypatch)
    _probes(monkeypatch, **GONE)
    meta = await _obs_full(monkeypatch)
    assert meta["state"] == "on" and meta["reason"] == "enabled", meta
    # Switch unreadable, seed on, set still answers: never hidden.
    _health_env(monkeypatch, layout="ha", pack=None, seed="1", doc=None)
    _broken_switch(monkeypatch)
    _probes(monkeypatch, **UP)
    meta = await _obs_full(monkeypatch)
    assert meta["state"] == "on" and meta["reason"] == "own_monitoring_not_applied", meta
    # Probe error (not a confirmed absence): not verified, so never hidden.
    _health_env(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": True})
    _probes(monkeypatch, grafana=NOT_ANSWERING, loki=NOT_ANSWERING)
    meta = await _obs_full(monkeypatch)
    assert meta["state"] == "on", meta


# --- F2: Logs API ----------------------------------------------------------------------------------


def _assert_off_body(body: dict) -> None:
    assert body["obs_full"] is False, body
    assert body["detail"] == "off_by_choice" and body["reason"] == "own_monitoring", body
    assert OFF_WORDS in body["honesty"].lower(), body
    assert "not part of this edition" not in body["honesty"].lower(), body


def _assert_off_error(exc: HTTPException) -> None:
    assert exc.status_code == 404, (exc.status_code, exc.detail)
    detail = exc.detail
    assert isinstance(detail, dict), detail
    assert detail["code"] == "off_by_choice" and detail["reason"] == "own_monitoring", detail
    assert OFF_WORDS in detail["honesty"].lower(), detail


@pytest.mark.asyncio
async def test_f2_logs_services_and_stats_say_off_by_choice(monkeypatch: pytest.MonkeyPatch) -> None:
    _health_env(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": True})
    _probes(monkeypatch, **GONE)
    loki = _NoLoki()
    monkeypatch.setattr(classifier, "http_client", loki)
    services = await logs_api.logs_allowed_services(_principal=_user())
    _assert_off_body(services)
    assert services["services"] == []
    stats = await logs_api.loki_stats(_principal=_user())
    _assert_off_body(stats)
    assert stats["ready"] is False and stats["loki_url"] is None
    assert not loki.calls


@pytest.mark.asyncio
async def test_f2_no_loki_query_while_off_by_choice(monkeypatch: pytest.MonkeyPatch) -> None:
    _health_env(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": True})
    _probes(monkeypatch, **GONE)
    loki = _NoLoki()
    monkeypatch.setattr(classifier, "http_client", loki)
    record = AsyncMock()
    monkeypatch.setattr(admin_audit_chain, "record_admin_change", record)
    svc = sorted(config_mod.LOG_SERVICE_ALLOWLIST)[0]
    window = {"service": svc, "start_time": "2026-12-24T00:00:00Z", "end_time": "2026-12-24T01:00:00Z"}
    calls = [
        lambda: logs_api.logs_query(
            service=svc, search=None, minutes=15, limit=10, direction="backward", cursor=None,
            errors_only=False, principal=_user(),
        ),
        lambda: logs_api.logs_export(service=svc, search=None, minutes=15, direction="backward", principal=_user()),
        lambda: logs_api.logs_acknowledge(logs_api.LogAcknowledgeBody(**window), request=None, principal=_user()),
        lambda: logs_api.logs_delete(logs_api.LogDeleteBody(**window), request=None, principal=_user()),
        lambda: logs_api.loki_purge(logs_api.LokiPurgeBody(hours=24), request=None, principal=_user()),
    ]
    for call in calls:
        with pytest.raises(HTTPException) as ei:
            await call()
        _assert_off_error(ei.value)
    assert not loki.calls
    record.assert_not_called()


@pytest.mark.asyncio
async def test_f2_logs_unchanged_when_off_or_not_applied(monkeypatch: pytest.MonkeyPatch) -> None:
    for doc, probes in (
        ({"on": False}, GONE),  # switch off: Loki down is the old path
        ({"on": True}, UP),  # on, Loki still answers: never hidden
        ({"on": True}, {"grafana": ABSENT, "loki": NOT_ANSWERING}),  # round 2: hung Loki is not "off"
    ):
        _health_env(monkeypatch, layout="ha", pack=None, seed=None, doc=doc)
        _probes(monkeypatch, **probes)
        services = await logs_api.logs_allowed_services(_principal=_user())
        assert services["obs_full"] is True and services["services"], (doc, probes, services)
        assert "detail" not in services


@pytest.mark.asyncio
async def test_f2_logs_fail_safe_on_a_switch_read_error(monkeypatch: pytest.MonkeyPatch) -> None:
    # Unreadable switch, no seed, Loki gone: no choice was read, so the existing path (never "off").
    _health_env(monkeypatch, layout="ha", pack=None, seed=None, doc=None)
    _broken_switch(monkeypatch)
    _probes(monkeypatch, **GONE)
    services = await logs_api.logs_allowed_services(_principal=_user())
    assert services["obs_full"] is True and "detail" not in services, services
    # Unreadable switch, seed on, Loki still answers: never hidden.
    _health_env(monkeypatch, layout="ha", pack=None, seed="1", doc=None)
    _broken_switch(monkeypatch)
    _probes(monkeypatch, **UP)
    services = await logs_api.logs_allowed_services(_principal=_user())
    assert services["obs_full"] is True and "detail" not in services, services


@pytest.mark.asyncio
async def test_f2_edition_without_the_set_keeps_not_in_edition(monkeypatch: pytest.MonkeyPatch) -> None:
    _health_env(monkeypatch, layout="lite", pack="community", seed=None, doc={"on": True})
    _probes(monkeypatch, **GONE)
    services = await logs_api.logs_allowed_services(_principal=_user())
    assert services["obs_full"] is False and "detail" not in services, services
    assert "not part of this edition" in services["honesty"].lower()


# --- F2: notification links ------------------------------------------------------------------------


def _patch_collect(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import certificates as certificates_mod
    from sidecar.app import classifier_io

    monkeypatch.setattr(query_mod, "_prom_gauge", AsyncMock(return_value=None))
    monkeypatch.setattr(query_mod, "_am_firing", AsyncMock(return_value=(True, [])))
    monkeypatch.setattr(query_mod, "_http_ok", AsyncMock(return_value=True))
    monkeypatch.setattr(query_mod, "_read_banner", AsyncMock(return_value=None))
    monkeypatch.setattr(query_mod, "_read_ldap_last_test", AsyncMock(return_value=None))
    monkeypatch.setattr(certificates_mod, "_ca_path", lambda: Path(config_mod.__file__).parent / "does-not-exist" / "ca.crt")
    monkeypatch.setattr(classifier_io, "is_rbi_available", AsyncMock(return_value=True))
    monkeypatch.setenv("SWG_MGMT_IP", "192.0.2.10")
    monkeypatch.delenv("ADMIN_UI_SCHEME", raising=False)


@pytest.mark.asyncio
async def test_f2_no_grafana_link_while_off_by_choice(monkeypatch: pytest.MonkeyPatch) -> None:
    _health_env(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": True})
    _probes(monkeypatch, **GONE)
    _patch_collect(monkeypatch)
    body = await query_mod.collect_notifications()
    links = body["links"]
    # The Prometheus link is Grafana Explore (W9-2), so it goes with Grafana.
    assert "grafana" not in links and "prometheus" not in links, links
    assert not any("/grafana" in v for v in links.values()), links
    assert links["alertmanager"] == "http://192.0.2.10:9093", links
    off = body["links_off"]
    assert off["grafana"] == "off_by_choice" and off["prometheus"] == "off_by_choice", off
    assert OFF_WORDS in body["links_honesty"].lower(), body["links_honesty"]
    assert "prometheus and alerts stay on" in body["links_honesty"].lower(), body["links_honesty"]


@pytest.mark.asyncio
async def test_f2_grafana_link_kept_when_off_or_not_applied(monkeypatch: pytest.MonkeyPatch) -> None:
    for seed, doc, probes in (
        (None, {"on": False}, GONE),
        (None, {"on": True}, UP),  # on, Grafana still answers: never hidden
        ("1", None, {"grafana": RUNNING, "loki": ABSENT}),
        (None, {"on": True}, {"grafana": NOT_ANSWERING, "loki": ABSENT}),  # round 2: hung is not "off"
    ):
        _health_env(monkeypatch, layout="ha", pack=None, seed=seed, doc=doc)
        _probes(monkeypatch, **probes)
        _patch_collect(monkeypatch)
        body = await query_mod.collect_notifications()
        assert body["links"]["grafana"] == "http://192.0.2.10:8080/grafana/", (probes, body["links"])
        assert body["links"]["prometheus"] == "http://192.0.2.10:8080/grafana/explore", (probes, body["links"])
        assert "links_off" not in body and "links_honesty" not in body, probes


@pytest.mark.asyncio
async def test_f2_grafana_link_fail_safe_on_a_switch_read_error(monkeypatch: pytest.MonkeyPatch) -> None:
    _health_env(monkeypatch, layout="ha", pack=None, seed="1", doc=None)
    _broken_switch(monkeypatch)
    _probes(monkeypatch, **UP)
    _patch_collect(monkeypatch)
    body = await query_mod.collect_notifications()
    assert body["links"]["grafana"].endswith("/grafana/"), body["links"]
    assert "links_off" not in body


# --- W9 lead item 2 (round 1): still_running() probes at the same time (the GET/PUT route) ----------


def _slow_client(delays: dict[str, float], gone: frozenset[str] = frozenset(), broken: frozenset[str] = frozenset()):
    class SlowClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, *_a, **_k):
            name = next(n for n in delays if n in str(url))
            await asyncio.sleep(delays[name])
            if name in broken:
                raise RuntimeError("probe broke")
            if name in gone:
                raise httpx.ConnectError("gone")
            return MagicMock(status_code=200, text="ready")

    return lambda *a, **k: SlowClient()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("gone", "broken", "want"),
    [
        (frozenset(), frozenset(), ["grafana_ha", "loki"]),
        (frozenset({"loki"}), frozenset(), ["grafana_ha"]),
        (frozenset({"grafana"}), frozenset(), ["loki"]),
        (frozenset({"grafana", "loki"}), frozenset(), []),
        # Round 3 (CTO RULING W9-6 Q-APPLIED): an error is "not answering", not "still running".
        (frozenset({"loki"}), frozenset({"grafana"}), []),
    ],
)
async def test_still_running_probes_at_the_same_time(
    monkeypatch: pytest.MonkeyPatch, gone: frozenset[str], broken: frozenset[str], want: list[str]
) -> None:
    # Loki answers first: the list order must still follow probe_urls() (grafana_ha, loki).
    monkeypatch.setattr(httpx, "AsyncClient", _slow_client({"grafana": 1.5, "loki": 1.2}, gone, broken))
    t0 = time.monotonic()
    got = await own_monitoring.still_running()
    elapsed = time.monotonic() - t0
    assert got == want, got
    assert elapsed < 2.5, f"probes ran one after another: {elapsed:.2f} s"


# --- Round 3 (CTO RULING W9-6 Q-APPLIED): GET/PUT /admin/monitoring/own use the strict rule ----------


def _err(kind: str) -> BaseException:
    """The error chain httpx raises for ``kind`` (the OSError sits under the httpx error)."""
    if kind == "timeout":
        return httpx.ConnectTimeout("timed out")
    if kind == "bare":
        return httpx.ConnectError("gone")  # no cause at all: not a confirmed absence
    if kind == "broken":
        return RuntimeError("probe broke")
    cause = {
        "refused": ConnectionRefusedError(111, "Connection refused"),
        "nxdomain": socket.gaierror(socket.EAI_NONAME, "Name or service not known"),
        "dns_fail": socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution"),
    }[kind]
    exc = httpx.ConnectError(str(cause))
    exc.__cause__ = cause
    return exc


def _route_client(monkeypatch: pytest.MonkeyPatch, outcome: dict[str, str]) -> list[str]:
    """Each probe answers or raises as ``outcome`` says (``grafana`` / ``loki``: ``up`` or an ``_err`` kind)."""
    urls: list[str] = []

    class Client:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, *_a, **_k):
            if not any(part in str(url) for part in ("grafana", "loki")):
                return MagicMock(status_code=200, text="ok")  # not a monitoring probe
            urls.append(str(url))
            kind = outcome["loki" if "loki" in str(url) else "grafana"]
            if kind != "up":
                raise _err(kind)
            return MagicMock(status_code=200, text="ok")

    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **k: Client())
    return urls


@pytest.fixture
def route_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """The route with its real probe (the phase-1 ``env`` fixture stubs it): HA, switch stored in a fake."""
    registry_loader.load_registry_raw.cache_clear()
    monkeypatch.setenv("SWG_LAYOUT", "ha")
    for name in ("SWG_PACK", "SWG_MODULES_ENABLED", "SWG_OWN_MONITORING"):
        monkeypatch.delenv(name, raising=False)
    session_env(monkeypatch, tmp_path, [account("root", ["superadmin"])])
    store = FakeCollection()
    monkeypatch.setattr(
        database_mod, "authenticated_collection", lambda name: store if name == "own_monitoring" else None
    )

    async def agent(method, path, json=None, *, timeout=None):
        on = bool((json or {}).get("own_monitoring"))
        return {"state": "on" if on else "off", "stopped": MONITORING_SET if on else [], "started": []}

    monkeypatch.setattr(own_monitoring, "host_agent_request", agent)
    return store


R3_CASES = [
    # (grafana, loki) -> (applied, still_running, not_answering)
    (("refused", "refused"), (True, [], [])),
    (("nxdomain", "refused"), (True, [], [])),
    (("timeout", "refused"), (False, [], ["grafana_ha"])),
    (("refused", "dns_fail"), (False, [], ["loki"])),
    (("bare", "nxdomain"), (False, [], ["grafana_ha"])),
    (("broken", "up"), (False, ["loki"], ["grafana_ha"])),
    (("up", "timeout"), (False, ["grafana_ha"], ["loki"])),
    (("up", "up"), (False, ["grafana_ha", "loki"], [])),
]


@pytest.mark.parametrize(("outcome", "want"), R3_CASES)
def test_r3_route_applied_uses_the_strict_rule(route_env, monkeypatch, outcome, want) -> None:
    urls = _route_client(monkeypatch, {"grafana": outcome[0], "loki": outcome[1]})
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        put = client.put(ROUTE, json={"on": True}, headers=cookie_header(sid))
        got = client.get(ROUTE, headers=cookie_header(sid)).json()
    assert put.status_code == 200, put.text
    applied, running, not_answering = want
    for body in (put.json(), got):
        assert body["on"] is True, body
        assert (body["applied"], body["still_running"], body["not_answering"]) == want, (outcome, body)
        # Never "applied" while a service the switch stops answers or is not answering.
        assert body["applied"] is (not running and not not_answering)
    assert len(urls) == 4, urls  # PUT and GET each probed both services


def test_r3_route_off_probes_nothing_and_names_nothing(route_env, monkeypatch) -> None:
    urls = _route_client(monkeypatch, {"grafana": "timeout", "loki": "up"})
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        got = client.get(ROUTE, headers=cookie_header(sid)).json()
        put = client.put(ROUTE, json={"on": False}, headers=cookie_header(sid)).json()
    for body in (got, put):
        assert body["on"] is False and body["applied"] is None, body
        assert body["still_running"] == [] and body["not_answering"] == [], body
    assert urls == []


@pytest.mark.parametrize(
    ("cached", "outcome", "want"),
    [
        (GONE, {"grafana": "up", "loki": "refused"}, (False, ["grafana_ha"], [])),
        (GONE, {"grafana": "refused", "loki": "timeout"}, (False, [], ["loki"])),
        (UP, {"grafana": "refused", "loki": "nxdomain"}, (True, [], [])),
    ],
)
def test_r3_put_answers_from_a_fresh_probe_never_the_cache(route_env, monkeypatch, cached, outcome, want) -> None:
    """A fresh cache says the opposite: the PUT (and GET) answer still follows the live probe."""
    kicks = _probes(monkeypatch, **cached)
    urls = _route_client(monkeypatch, outcome)
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        put = client.put(ROUTE, json={"on": True}, headers=cookie_header(sid)).json()
        probed_by_put = len(urls)
        got = client.get(ROUTE, headers=cookie_header(sid)).json()
    assert probed_by_put == 2, urls
    for body in (put, got):
        assert (body["applied"], body["still_running"], body["not_answering"]) == want, body
    assert kicks == []


@pytest.mark.asyncio
async def test_r3_probe_now_runs_the_probes_at_the_same_time(monkeypatch) -> None:
    # Loki answers first: the lists still follow probe_urls() order.
    monkeypatch.setattr(
        httpx, "AsyncClient", _slow_client({"grafana": 1.5, "loki": 1.2}, broken=frozenset({"grafana"}))
    )
    t0 = time.monotonic()
    got = await own_monitoring.probe_now()
    assert time.monotonic() - t0 < 2.5, "probes ran one after another"
    assert got == {"still_running": ["loki"], "not_answering": ["grafana_ha"]}, got


@pytest.mark.asyncio
async def test_r3_probe_now_never_raises_and_never_says_gone(monkeypatch) -> None:
    def broken(*_a, **_k):
        raise RuntimeError("no client")

    monkeypatch.setattr(httpx, "AsyncClient", broken)
    got = await own_monitoring.probe_now()
    assert got == {"still_running": [], "not_answering": ["grafana_ha", "loki"]}, got


def test_r3_route_field_is_the_one_the_console_reads() -> None:
    """Same name as effective.py's ``obs_full.not_answering`` and part B's reader (read only here)."""
    view = (REPO / "admin-ui/src/features/system/settings/ownMonitoringView.js").read_text()
    effective = (REPO / "sidecar/app/modules/effective.py").read_text()
    assert "a.not_answering" in view
    assert 'meta["not_answering"]' in effective
    assert '"not_answering":' in (REPO / "sidecar/app/own_monitoring.py").read_text()
