"""W6-GREYBAND-DIAG: the grey-band page fetch has one total deadline (PAGE_FETCH_TOTAL_SECONDS).

httpx.Timeout(3.0) bounds each operation only. Measured against local fakes before this fix: 3
redirects with a 2.9 s first byte per hop took 11.6 s, a trickled body 15 s, a silent resolver 10 s,
so a grey-band ``POST /classify`` hit ``classify_pipeline_timeout`` at 9.5 s (block for a
fail-closed tenant, allow for a fail-open one) without the page model ever being called.

With the deadline the fetch is "could not check" by 3.5 s and the edge score decides: RBI (block
when RBI is down), for both tenant settings. Every test here runs the real defaults (per-operation
3.0 s, total 3.5 s, pipeline 9.5 s) against a slow HTTP server on 127.0.0.1.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import classifier_ml as ml
from sidecar.app import classifier_utils as cu
from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.app import rbi_service
from sidecar.app.classifier_metrics import page_fetch_counter
from sidecar.tests.test_resilience import _patch_resilience_lifespan, _resilience_identity
from sidecar.tests.test_w6f_milvus_breaker import profile_without_milvus, reset_milvus_state

REPO = Path(__file__).resolve().parents[2]
PAGE = b"<html><body><p>Sign in to verify your account password.</p></body></html>"
GREY_EDGE = 0.995  # default band [0.99, 0.998)


def _serve(conn: socket.socket, port: int) -> None:
    """One request: /redir?n=&d= (wait d, then 302 until n=0), /trickle?gap=&n= (1 byte per gap)."""
    try:
        conn.settimeout(30)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                return
            data += chunk
        target = urlparse(data.split(b" ", 2)[1].decode())
        q = {k: v[0] for k, v in parse_qs(target.query).items()}
        if target.path == "/trickle":
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n")
            for _ in range(int(q["n"])):
                time.sleep(float(q["gap"]))
                conn.sendall(b"a")
            return
        n, d = int(q.get("n", "0")), float(q.get("d", "0"))
        time.sleep(d)
        if n > 0:
            loc = f"http://slow.test:{port}/redir?n={n - 1}&d={d}"
            conn.sendall(f"HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
        else:
            head = f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {len(PAGE)}\r\nConnection: close\r\n\r\n"
            conn.sendall(head.encode() + PAGE)
    except OSError:
        pass
    finally:
        conn.close()


@pytest.fixture
def slow_server():
    """Slow HTTP fake on 127.0.0.1 only; ``*.test`` names are pinned to it."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    port = sock.getsockname()[1]

    def loop():
        while True:
            try:
                conn, _ = sock.accept()
            except OSError:
                return
            threading.Thread(target=_serve, args=(conn, port), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    yield port
    sock.close()


def _pin_to(port: int):
    """Test pin: the real builder refuses loopback (SSRF guard), so map *.test to the fake."""

    def build(url: str):
        u = urlparse(url)
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        return f"http://127.0.0.1:{port}{path}", {"Host": u.hostname}, {}

    return build


def _deadline_count() -> float:
    return page_fetch_counter.labels(result="deadline")._value.get()


def test_default_deadline_leaves_the_page_model_its_budget() -> None:
    """3.5 s by default: 9.5 pipeline - 5.5 page model - 0.5 edge/margin."""
    env = {k: v for k, v in os.environ.items()}
    for k in ("PAGE_FETCH_TOTAL_SECONDS", "CLASSIFY_PIPELINE_TIMEOUT_SECONDS", "TRITON_INFER_TIMEOUT_SEC"):
        env.pop(k, None)
    out = subprocess.run(
        [
            sys.executable,
            "-c",
            "from sidecar.app import config as c; "
            "print(c.PAGE_FETCH_TOTAL_SECONDS, c.TRITON_INFER_TIMEOUT_SEC, c.CLASSIFY_PIPELINE_TIMEOUT_SECONDS)",
        ],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    ).stdout.split()
    fetch, heavy, pipeline = (float(x) for x in out[-3:])
    assert fetch == 3.5
    assert fetch + heavy + 0.5 <= pipeline


@pytest.mark.parametrize(
    "path",
    [
        "/redir?n=3&d=1.2",  # 4 hops x 1.2 s = 4.8 s, each hop inside the 3 s per-operation timeout
        "/trickle?gap=1&n=8",  # headers at once, then 1 byte per second: no single read waits 3 s
    ],
)
@pytest.mark.asyncio
async def test_slow_fetch_ends_at_the_deadline(monkeypatch, slow_server, path) -> None:
    monkeypatch.setattr(config_mod, "CLASSIFY_FETCH_PAGE_TEXT", True)
    monkeypatch.setattr(classifier, "build_pinned_page_fetch_request", _pin_to(slow_server))
    before = _deadline_count()
    t0 = time.monotonic()
    text = await ml.fetch_page_text(f"http://slow.test:{slow_server}{path}")
    took = time.monotonic() - t0
    assert text == ""
    assert config_mod.PAGE_FETCH_TOTAL_SECONDS <= took < config_mod.PAGE_FETCH_TOTAL_SECONDS + 0.7
    assert _deadline_count() == before + 1


@pytest.mark.asyncio
async def test_silent_resolver_ends_at_the_deadline(monkeypatch) -> None:
    """A name server that never answers (glibc: 5 s x 2 tries) no longer holds the fetch."""
    monkeypatch.setattr(config_mod, "CLASSIFY_FETCH_PAGE_TEXT", True)
    monkeypatch.setattr(classifier, "build_pinned_page_fetch_request", cu.build_pinned_page_fetch_request)

    def silent(host, port, *a, **k):
        time.sleep(5.0)
        raise socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")

    with patch("sidecar.app.classifier_utils.socket.getaddrinfo", silent):
        t0 = time.monotonic()
        text = await ml.fetch_page_text("http://no-answer.test/login")
        took = time.monotonic() - t0
    assert text == ""
    assert took < config_mod.PAGE_FETCH_TOTAL_SECONDS + 0.7


@pytest.mark.asyncio
async def test_page_in_time_is_still_read(monkeypatch, slow_server) -> None:
    monkeypatch.setattr(config_mod, "CLASSIFY_FETCH_PAGE_TEXT", True)
    monkeypatch.setattr(classifier, "build_pinned_page_fetch_request", _pin_to(slow_server))
    text = await ml.fetch_page_text(f"http://slow.test:{slow_server}/redir?n=3&d=0.2")
    assert "verify your account" in text


def _classify(monkeypatch, port: int, path: str, *, fail_open: bool, rbi_up: bool = True):
    reset_milvus_state(monkeypatch)
    profile_without_milvus(monkeypatch)  # Lite, as on lab1
    _patch_resilience_lifespan(monkeypatch)
    monkeypatch.setattr(config_mod, "CLASSIFY_FETCH_PAGE_TEXT", True)
    monkeypatch.setattr(config_mod, "EDGE_FETCH_BELOW", 0.99)
    monkeypatch.setattr(config_mod, "EDGE_BLOCK_AT", 0.998)
    monkeypatch.setattr(config_mod, "HEAVY_AI_IN_DECISION", True)
    monkeypatch.setattr(config_mod, "FAIL_OPEN", fail_open)
    monkeypatch.setattr(config_mod, "fail_open_on_degraded", lambda **_k: fail_open)
    monkeypatch.setattr(classifier.tracing, "get_tracer", lambda: None)
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "call_triton", AsyncMock(return_value=GREY_EDGE))  # edge
    heavy = AsyncMock(return_value=0.999)  # page model: would push a fetched page over EDGE_BLOCK_AT
    monkeypatch.setattr(ml, "call_triton", heavy)
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    monkeypatch.setattr(classifier, "build_pinned_page_fetch_request", _pin_to(port))
    monkeypatch.setattr(classifier, "is_rbi_available", AsyncMock(return_value=rbi_up))
    monkeypatch.setattr(
        rbi_service,
        "begin_saas_rbi_launch",
        AsyncMock(return_value={"status": "ok", "redirect_url": "https://rbi.test/s"}),
    )
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _resilience_identity
    try:
        with TestClient(app_main.app) as client:
            t0 = time.monotonic()
            r = client.post("/classify", json={"url": f"http://grey.test:{port}{path}", "method": "GET"})
            return r.json(), time.monotonic() - t0, heavy
    finally:
        app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)


@pytest.mark.parametrize("fail_open", [False, True])
def test_grey_page_that_cannot_be_fetched_in_time_is_rbi(monkeypatch, slow_server, fail_open) -> None:
    """The lab-measured shape (4 hops x 2.9 s = 11.6 s): RBI by edge score, not a 9.5 s timeout."""
    body, took, heavy = _classify(monkeypatch, slow_server, "/redir?n=3&d=2.9", fail_open=fail_open)
    assert body["verdict"] == "rbi", body  # before: block (fail-closed) / allow (fail-open), 9.5 s
    assert body.get("reason") != "classify_pipeline_timeout"
    assert not body.get("degraded")
    assert body["score"] == pytest.approx(GREY_EDGE)
    assert took < config_mod.PAGE_FETCH_TOTAL_SECONDS + 1.5 < config_mod.CLASSIFY_PIPELINE_TIMEOUT_SECONDS
    heavy.assert_not_awaited()


def test_grey_page_not_fetched_in_time_with_rbi_down_is_not_allowed(monkeypatch, slow_server) -> None:
    """RBI down: the existing rbi_isolation_unavailable answer (block; the D14 warning page when
    AI_ONLY_ACTION=warn), never allow, even for a fail-open tenant."""
    from sidecar.app import jwt_tokens
    from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH

    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(RSA_PRIVATE_KEY_PATH))
    jwt_tokens._load_jwt_private_key.cache_clear()
    body, _took, _heavy = _classify(monkeypatch, slow_server, "/redir?n=3&d=2.9", fail_open=True, rbi_up=False)
    assert body["verdict"] == ("warn" if config_mod.AI_ONLY_ACTION == "warn" else "block")
    assert body["reason"] == "rbi_isolation_unavailable"


def test_grey_page_fetched_in_time_still_reaches_the_page_model(monkeypatch, slow_server) -> None:
    body, _took, heavy = _classify(monkeypatch, slow_server, "/redir?n=1&d=0.2", fail_open=True)
    heavy.assert_awaited_once()
    assert body["score"] == pytest.approx((GREY_EDGE + 0.999) / 2)
    assert body["verdict"] == "rbi"
