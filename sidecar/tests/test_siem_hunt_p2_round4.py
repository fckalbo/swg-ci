"""Hunt P2 SIEM round 4: close the two gaps named in round 3.

1. DNS rebinding: the host is resolved once, every address is checked, and the POST goes to the
   checked address (IP literal) with the original Host header and, for https, the host name as
   SNI so certificate checks still use the name. A resolver that answers a public address first
   and 127.0.0.1 afterwards never gets a connection to loopback.
2. Switching transport (webhook <-> syslog) or changing the syslog host or port discards held
   events like a URL change: same audit count, same response field, nothing old sent.
"""

from __future__ import annotations

import asyncio
import json
import socket
import time
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.integrations import export_buffer
from sidecar.app.workers import siem_forwarder as siem
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

KEY = "swg:integrations:log_export"
PUBLIC_IP = "203.0.113.10"
PUBLIC_IP6 = "2001:db8::10"


def _ev(n: int) -> dict[str, Any]:
    return {"event_type": "block", "url": f"https://held{n}.example/", "source": {"mongo_id": f"h{n}"}}


class _Rebinding:
    """getaddrinfo stand-in: the first lookup answers ``first``, every later one 127.0.0.1."""

    def __init__(self, first: str) -> None:
        self.first = first
        self.calls: list[str] = []

    def __call__(self, host, port, family=0, type=0, proto=0, flags=0):  # noqa: A002
        self.calls.append(str(host))
        addr = self.first if len(self.calls) == 1 else "127.0.0.1"
        if ":" in addr:
            return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (addr, int(port or 0), 0, 0))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr, int(port or 0)))]


# ---------- 1. connect to the address that was checked ----------


@pytest.mark.parametrize(
    "url,ip,want_url_host,want_host_header,want_sni",
    [
        ("https://siem.example/hook?t=1", PUBLIC_IP, PUBLIC_IP, "siem.example", "siem.example"),
        ("https://siem.example:8443/hook", PUBLIC_IP, PUBLIC_IP, "siem.example:8443", "siem.example"),
        ("http://siem.example:8088/hook", PUBLIC_IP, PUBLIC_IP, "siem.example:8088", None),
        ("https://siem.example/hook", PUBLIC_IP6, PUBLIC_IP6, "siem.example", "siem.example"),
    ],
)
@pytest.mark.parametrize("n_events", [1, 3])
@pytest.mark.asyncio
async def test_post_goes_to_checked_address_with_host_and_sni(
    monkeypatch, url, ip, want_url_host, want_host_header, want_sni, n_events
) -> None:
    resolver = _Rebinding(ip)
    monkeypatch.setattr(socket, "getaddrinfo", resolver)
    seen: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200)

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        ok, _s, err = await siem._webhook_post(client, url, [_ev(i) for i in range(n_events)], max_attempts=1)
    assert ok is True, err
    assert len(resolver.calls) == 1, "resolve once only"
    assert len(seen) == 1
    req = seen[0]
    assert req.url.host == want_url_host
    assert req.url.path == "/hook"
    assert req.headers["host"] == want_host_header
    assert req.extensions.get("sni_hostname") == want_sni


@pytest.mark.asyncio
async def test_retries_reuse_the_checked_address(monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_BACKOFF_BASE_SEC", 0.01)
    monkeypatch.setattr(siem.asyncio, "sleep", AsyncMock())
    resolver = _Rebinding(PUBLIC_IP)
    monkeypatch.setattr(socket, "getaddrinfo", resolver)
    hosts: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        hosts.append(request.url.host)
        return httpx.Response(503)

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        ok, status, _e = await siem._webhook_post(client, "https://siem.example/hook", [_ev(1)], max_attempts=3)
    assert ok is False and status == 503
    assert hosts == [PUBLIC_IP] * 3
    assert len(resolver.calls) == 1


class _RecordingBackend:
    """httpcore network backend: records where the real httpx stack connects, never connects."""

    def __init__(self) -> None:
        self.tcp: list[tuple[str, int]] = []
        self.tls_names: list[str | None] = []

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        self.tcp.append((host, port))
        backend = self

        class _Stream:
            async def start_tls(self, ssl_context, server_hostname=None, timeout=None):
                backend.tls_names.append(server_hostname)
                raise OSError("test backend: no TLS")

            async def aclose(self) -> None:
                return None

            def get_extra_info(self, _info):
                return None

        if port == 443:
            return _Stream()
        raise OSError("test backend: no TCP")

    async def connect_unix_socket(self, *a, **k):
        raise OSError("no unix sockets")

    async def sleep(self, seconds: float) -> None:
        return None


@pytest.mark.asyncio
async def test_rebinding_resolver_never_gets_a_loopback_connection(monkeypatch) -> None:
    """Real httpx/httpcore stack, network backend replaced: the public address is checked and
    connected to; the second (loopback) answer is never asked for, and TLS uses the host name."""
    resolver = _Rebinding(PUBLIC_IP)
    monkeypatch.setattr(socket, "getaddrinfo", resolver)
    transport = httpx.AsyncHTTPTransport(retries=0)
    backend = _RecordingBackend()
    transport._pool._network_backend = backend  # test-only: no socket is opened
    async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
        ok, _s, err = await siem._webhook_post(client, "https://siem.example/hook", [_ev(1)], max_attempts=1)
    assert ok is False
    assert backend.tcp == [(PUBLIC_IP, 443)]
    assert all(h != "127.0.0.1" for h, _p in backend.tcp)
    assert backend.tls_names == ["siem.example"]
    assert len(resolver.calls) == 1


@pytest.mark.asyncio
async def test_test_button_shapes_are_pinned_too(monkeypatch) -> None:
    resolver = _Rebinding(PUBLIC_IP)
    monkeypatch.setattr(socket, "getaddrinfo", resolver)

    async def _url() -> str:
        return "https://siem.example/hook"

    monkeypatch.setattr(siem, "_resolve_webhook_url", _url)
    hosts: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        hosts.append(request.url.host)
        return httpx.Response(200)

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        out = await siem.send_test_events(client, {"event_type": "test"})
    # Each POST resolves and checks once. The first shape goes to the checked public address;
    # the resolver then rebinds to loopback, so the second shape is refused, never sent there.
    assert hosts == [PUBLIC_IP]
    assert "127.0.0.1" not in hosts
    assert out["ok"] is False
    assert "batch_gzip" in out["error"] and "refused" in out["error"]
    assert len(resolver.calls) == 2


# ---------- 2. transport / syslog destination change discards held events ----------


@pytest.fixture
def app_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "SIEM_EXPORT_SPILL_PATH", str(tmp_path / "spill.jsonl"))
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(database_mod, "siem_dead_letter_collection", MagicMock(insert_one=AsyncMock()))
    _meta, audit = _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    return {"redis": redis, "audit": audit, "auth": {"Authorization": f"Bearer {tok}"}}


def _hold(n: int) -> None:
    async def _go() -> None:
        for i in range(1, n + 1):
            await export_buffer.spill_export_event(_ev(i))

    asyncio.run(_go())


def _store(app_env, **cfg) -> None:
    base = {
        "enabled": True,
        "circuit_state": "open",
        "circuit_opened_at": "2026-12-21T10:00:00+00:00",
        "circuit_retry_at": time.time() + 600,
    }
    app_env["redis"].kv[KEY] = json.dumps({**base, **cfg})


def _put(app_env, body: dict) -> dict:
    with TestClient(app_main.app) as client:
        r = client.put("/admin/integrations/log-export", json=body, headers=app_env["auth"])
    assert r.status_code == 200, r.text
    return r.json()


def _audit_count(app_env) -> int:
    rows = [r for r in app_env["audit"].rows if (r.get("details") or {}).get("state") == "completed"]
    return rows[-1]["details"]["held_discarded"]


SYSLOG_A = {"destination_type": "syslog", "syslog_host": "10.0.0.9", "syslog_port": 514}


@pytest.mark.parametrize(
    "stored,body",
    [
        # webhook -> syslog, URL untouched
        (
            {"destination_type": "webhook", "webhook_url": "https://siem.example/hook"},
            {"enabled": True, **SYSLOG_A},
        ),
        # syslog -> webhook (URL already saved earlier)
        (
            {**SYSLOG_A, "webhook_url": "https://siem.example/hook"},
            {"enabled": True, "destination_type": "webhook", "syslog_host": "10.0.0.9", "syslog_port": 514},
        ),
        # syslog host changes
        (SYSLOG_A, {"enabled": True, **SYSLOG_A, "syslog_host": "10.0.0.10"}),
        # syslog port changes
        (SYSLOG_A, {"enabled": True, **SYSLOG_A, "syslog_port": 1514}),
    ],
)
def test_destination_change_discards_held_events(app_env, stored: dict, body: dict) -> None:
    _store(app_env, **stored)
    _hold(3)
    out = _put(app_env, body)
    assert out["held_discarded"] == 3
    assert _audit_count(app_env) == 3
    assert asyncio.run(export_buffer.spill_waiting_count()) == 0


@pytest.mark.parametrize(
    "body",
    [
        {"enabled": True, **SYSLOG_A},
        {"enabled": True, **SYSLOG_A, "syslog_host": " 10.0.0.9 "},
        {"enabled": True, **SYSLOG_A, "format": "cef"},
    ],
)
def test_same_syslog_destination_keeps_held_events(app_env, body: dict) -> None:
    _store(app_env, **SYSLOG_A)
    _hold(2)
    out = _put(app_env, body)
    assert out["held_discarded"] == 0
    assert asyncio.run(export_buffer.spill_waiting_count()) == 2


def test_transport_switch_then_recovery_sends_nothing_old(app_env, monkeypatch) -> None:
    _store(app_env, destination_type="webhook", webhook_url="https://siem.example/hook")
    _hold(3)
    _put(app_env, {"enabled": True, **SYSLOG_A})
    lines: list[str] = []

    async def _syslog(batch, *, host, port):
        lines.extend(batch)
        return True

    monkeypatch.setattr(siem, "send_syslog_lines", _syslog)
    asyncio.run(siem._replay_held_events(MagicMock()))
    assert lines == []


def test_stale_lines_after_syslog_host_change_are_never_sent(app_env, monkeypatch) -> None:
    """Belt and braces: lines held for the old syslog host that are still on disk are dropped."""
    _store(app_env, **SYSLOG_A, circuit_state="closed")
    _hold(2)
    cfg = json.loads(app_env["redis"].kv[KEY])
    cfg.update({"syslog_host": "10.0.0.10", "destination_epoch": int(cfg.get("destination_epoch") or 0) + 1})
    app_env["redis"].kv[KEY] = json.dumps(cfg)
    lines: list[str] = []

    async def _syslog(batch, *, host, port):
        lines.extend(batch)
        return True

    monkeypatch.setattr(siem, "send_syslog_lines", _syslog)
    asyncio.run(siem._replay_held_events(MagicMock()))
    assert lines == []


def test_siem_clients_never_take_the_proxy_path() -> None:
    """httpcore 1.0.9 tunnels https through an HTTP proxy with the remote origin host (the pinned
    IP) as TLS server_hostname and ignores ``sni_hostname`` (http_proxy.py). That path cannot
    keep the name check, so SIEM clients do not read proxy settings from the environment."""
    import re

    from sidecar.app.integrations import routes as routes_mod

    # Retargeted (ruling W9-1 TEST-BUTTON-RETARGET, §12.3): the Test is sent by the exporter's
    # worker in siem_forwarder, so every SIEM client lives there; the route builds none at all.
    src = Path(siem.__file__).read_text(encoding="utf-8")
    ctors = re.findall(r"httpx\.AsyncClient\(([^)]*)\)", src)
    assert ctors, siem.__name__
    for args in ctors:
        assert "trust_env=False" in args, f"{siem.__name__}: httpx.AsyncClient({args})"
        assert "proxy" not in args, f"{siem.__name__}: httpx.AsyncClient({args})"
    route_src = Path(routes_mod.__file__).read_text(encoding="utf-8")
    assert not re.search(r"httpx\.(Async)?Client\(", route_src), "the Test route must not build an HTTP client"


def test_the_test_workers_client_never_takes_the_proxy_path(monkeypatch, tmp_path) -> None:
    """The client the exporter's Test worker actually builds: trust_env off, no proxy, even with
    proxy variables in the environment."""
    from sidecar.tests.siem_test_worker_harness import run_test_worker

    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_MAX_ATTEMPTS", 1)
    redis = PolicyRedis()
    redis.kv["swg:integrations:log_export"] = json.dumps(
        {"enabled": True, "destination_type": "webhook", "webhook_url": "https://siem.example/hook"}
    )
    monkeypatch.setattr(database_mod, "redis_client", redis)
    built: list[dict[str, Any]] = []
    real_client = httpx.AsyncClient

    def _spy(*args, **kwargs):
        built.append(dict(kwargs))
        # The product's kwargs are recorded above; the transport only keeps the test off the network.
        return real_client(*args, **kwargs, transport=httpx.MockTransport(lambda _req: httpx.Response(200)))

    async def _resolve(host: str, port: int) -> list[str]:
        return ["203.0.113.10"]

    monkeypatch.setattr(siem, "_resolve_all", _resolve)
    monkeypatch.setattr(siem.httpx, "AsyncClient", _spy)
    result = run_test_worker(monkeypatch, redis)
    assert built, "the worker built no client"
    assert result["status"] == "ok", result
    for kwargs in built:
        assert kwargs.get("trust_env") is False, kwargs
        assert "proxy" not in kwargs and "proxies" not in kwargs and "mounts" not in kwargs, kwargs
