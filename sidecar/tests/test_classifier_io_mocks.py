"""classifier I/O helpers with mocks: Redis, HTTP, Goblin hop, GPU slots."""

from __future__ import annotations

import asyncio
import socket
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from sidecar import circuit_breaker
from sidecar.app import classifier
from sidecar.app import classifier_io
from sidecar.app import classifier_ml
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.tests.conftest import FakeHttpClient


def test_is_internal_or_reserved_blocks_loopback_and_metadata() -> None:
    """Verify is internal or reserved blocks loopback and metadata."""
    assert classifier.is_internal_or_reserved("http://127.0.0.1/page") is True
    assert classifier.is_internal_or_reserved("http://169.254.169.254/latest/meta-data") is True
    assert classifier.is_internal_or_reserved("http://localhost/page") is True


def test_is_internal_or_reserved_blocks_dns_to_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify is internal or reserved blocks dns to metadata."""
    def fake_getaddrinfo(host, *_a, **_k):
        if host == "evil.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))]
        raise socket.gaierror("unexpected host")

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    assert classifier.is_internal_or_reserved("http://evil.example/page") is True


@pytest.mark.asyncio
async def test_fetch_page_text_ssrf_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify fetch page text ssrf blocked."""
    called = {"stream": False}

    def _stream(*_a, **_k):
        called["stream"] = True
        raise AssertionError("http_client.stream should not run for internal URLs")

    monkeypatch.setattr(classifier, "http_client", MagicMock(stream=_stream))
    text = await classifier.fetch_page_text("http://127.0.0.1/internal")
    assert text == ""
    assert called["stream"] is False


@pytest.mark.asyncio
async def test_is_threat_feed_blocklisted_empty() -> None:
    """Verify is threat feed blocklisted empty."""
    assert await classifier.is_threat_feed_blocklisted("  ") is False


@pytest.mark.asyncio
async def test_is_threat_feed_blocklisted_hit(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify is threat feed blocklisted hit."""
    async def fake_rc(_func, *_a, **_k):
        return 1

    monkeypatch.setattr(classifier, "_redis_call", fake_rc)
    monkeypatch.setattr(classifier.database, "redis_client", MagicMock())
    assert await classifier.is_threat_feed_blocklisted("https://bad.example") is True


@pytest.mark.asyncio
async def test_is_threat_feed_blocklisted_circuit_open(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify is threat feed blocklisted circuit open."""
    async def fake_rc(_func, *_a, **_k):
        return circuit_breaker.CIRCUIT_OPEN

    monkeypatch.setattr(classifier, "_redis_call", fake_rc)
    monkeypatch.setattr(classifier.database, "redis_client", MagicMock())
    assert await classifier.is_threat_feed_blocklisted("https://x.com") is circuit_breaker.CIRCUIT_OPEN


@pytest.mark.asyncio
async def test_acquire_release_gpu_slot(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify acquire release gpu slot."""
    calls = {"n": 0}
    redis = MagicMock()

    async def fake_set(*_a, **_k):
        calls["n"] += 1
        return calls["n"] == 1

    redis.set = AsyncMock(side_effect=fake_set)
    redis.eval = AsyncMock(return_value=1)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(config_mod, "GPU_MAX_CONCURRENT_HEAVY", 2)
    idx, tok = await classifier.acquire_distributed_gpu_slot()
    assert idx is not None and tok is not None
    await classifier.release_distributed_gpu_slot(idx, tok)
    redis.eval.assert_called()


@pytest.mark.asyncio
async def test_acquire_gpu_slot_all_busy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify acquire gpu slot all busy."""
    redis = MagicMock()
    redis.set = AsyncMock(return_value=False)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(config_mod, "GPU_MAX_CONCURRENT_HEAVY", 2)
    idx, tok = await classifier.acquire_distributed_gpu_slot()
    assert idx is None and tok is None


@pytest.mark.asyncio
async def test_release_gpu_slot_noop_when_none() -> None:
    """Verify release gpu slot noop when none."""
    await classifier.release_distributed_gpu_slot(None, None)


@pytest.mark.asyncio
async def test_fetch_page_text_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify fetch page text ok."""
    from contextlib import asynccontextmanager

    client = FakeHttpClient(get_text="<html><body>Hello</body></html>")

    @asynccontextmanager
    async def _pin_ctx():
        yield client

    monkeypatch.setattr(classifier_ml, "_page_fetch_client_ctx", _pin_ctx)
    monkeypatch.setattr(
        classifier,
        "build_pinned_page_fetch_request",
        lambda u: (u, {"Host": "example.com"}, {}),
    )
    text = await classifier.fetch_page_text("http://example.com")
    assert "Hello" in text
    assert text.startswith("TITLE:")


@pytest.mark.asyncio
async def test_fetch_page_text_truncates_large_body(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify fetch page text truncates large body."""
    huge = b"x" * (classifier._PAGE_FETCH_MAX_BYTES + 1024)
    monkeypatch.setattr(
        classifier,
        "build_pinned_page_fetch_request",
        lambda u: (u, {"Host": "example.com"}, {}),
    )

    class BigStreamClient:
        def stream(self, *_a, **_k):
            from sidecar.tests.conftest import _FakeStreamContext

            return _FakeStreamContext(huge)

    from contextlib import asynccontextmanager

    big = BigStreamClient()

    @asynccontextmanager
    async def _pin_ctx():
        yield big

    monkeypatch.setattr(classifier_ml, "_page_fetch_client_ctx", _pin_ctx)
    text = await classifier.fetch_page_text("http://example.com/big")
    assert "x" in text
    assert len(text) <= 2000
    assert text.startswith("TITLE:")


@pytest.mark.asyncio
async def test_fetch_page_text_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify fetch page text http error."""
    class BadClient:
        def stream(self, *_a, **_k):
            raise httpx.RequestError("x", request=MagicMock())

    monkeypatch.setattr(
        classifier,
        "build_pinned_page_fetch_request",
        lambda u: (u, {"Host": "x"}, {}),
    )
    from contextlib import asynccontextmanager

    bad = BadClient()

    @asynccontextmanager
    async def _pin_ctx():
        yield bad

    monkeypatch.setattr(classifier_ml, "_page_fetch_client_ctx", _pin_ctx)
    assert await classifier.fetch_page_text("http://x") == ""


@pytest.mark.asyncio
async def test_call_triton_non_200_raises_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    """HTTP errors from Triton raise TritonUnavailableError (no synthetic 0.5 score)."""
    class Client:
        async def post(self, url, json=None, **_kw):
            r = MagicMock()
            r.status_code = 404
            r.json = MagicMock(return_value={"error": "not found"})

            async def _aclose():
                return None

            r.aclose = _aclose
            return r

    monkeypatch.setattr(classifier, "http_client", Client())
    monkeypatch.setattr(classifier.tracing, "get_tracer", lambda: None)
    monkeypatch.setattr(classifier_ml, "_triton_breaker", classifier_ml._TritonBreaker())
    with pytest.raises(classifier_ml.TritonUnavailableError) as exc:
        await classifier.call_triton("http://z.com", classifier.TRITON_URL_EDGE)
    assert exc.value.reason == "http_404"


@pytest.mark.asyncio
async def test_create_rbi_session_success(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import rbi_service

    monkeypatch.setattr(classifier_io, "is_rbi_available", AsyncMock(return_value=True))
    monkeypatch.setattr(
        rbi_service,
        "create_or_reuse_saas_rbi_session",
        AsyncMock(
            return_value={
                "status": "ok",
                "connect_url": "https://hop.example/s1",
                "kasm_id": "s1",
                "rbi_session_id": "s1",
            }
        ),
    )
    url = await classifier.create_rbi_session("http://target/page")
    assert url == "https://hop.example/s1"


@pytest.mark.asyncio
async def test_create_rbi_session_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classifier_io._rbi_engine, "available", AsyncMock(return_value=False))
    assert await classifier.create_rbi_session("http://t") is None


@pytest.mark.asyncio
async def test_is_rbi_available_false(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classifier_io._rbi_engine, "available", AsyncMock(return_value=False))
    assert await classifier.is_rbi_available() is False


@pytest.mark.asyncio
async def test_is_rbi_available_true(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classifier_io._rbi_engine, "available", AsyncMock(return_value=True))
    assert await classifier.is_rbi_available() is True


@pytest.mark.asyncio
async def test_call_triton_edge_success(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify call triton edge success."""
    client = FakeHttpClient(post_json={"outputs": [{"data": [0.22]}]})
    monkeypatch.setattr(classifier, "http_client", client)
    monkeypatch.setattr(classifier.tracing, "get_tracer", lambda: None)
    score = await classifier.call_triton("http://z.com", classifier.TRITON_URL_EDGE)
    assert score == 0.22
    _url, payload = client.last_post
    assert payload["inputs"][0]["data"] == [["z.com/"]]


class _ConcurrentTrackingClient:
    """httpx stand-in that records peak concurrency and optional per-call delay."""

    def __init__(self, *, delay_s: float = 0.05, fail_urls: frozenset[str] = frozenset()):
        self.delay_s = delay_s
        self.fail_urls = fail_urls
        self.in_flight = 0
        self.peak_in_flight = 0
        self.post_count = 0
        self._lock = asyncio.Lock()

    async def post(self, url: str, json=None, **_kwargs):
        async with self._lock:
            self.in_flight += 1
            self.peak_in_flight = max(self.peak_in_flight, self.in_flight)
            self.post_count += 1
        try:
            await asyncio.sleep(self.delay_s)
            if json and json.get("inputs"):
                cell = json["inputs"][0]["data"][0][0]
                if cell in self.fail_urls:
                    raise httpx.ConnectError("simulated", request=MagicMock())
            r = MagicMock()
            r.status_code = 200
            score = 0.1 + (self.post_count % 5) * 0.1
            r.json = MagicMock(return_value={"outputs": [{"data": [score]}]})

            async def _aclose():
                return None

            r.aclose = _aclose
            return r
        finally:
            async with self._lock:
                self.in_flight -= 1


@pytest.mark.asyncio
async def test_call_triton_six_parallel_edge(monkeypatch: pytest.MonkeyPatch) -> None:
    """Six concurrent edge inferences should complete without cross-talk."""
    client = _ConcurrentTrackingClient(delay_s=0.08)
    monkeypatch.setattr(classifier, "http_client", client)
    monkeypatch.setattr(classifier.tracing, "get_tracer", lambda: None)

    urls = [f"http://parallel-{i}.example" for i in range(6)]
    scores = await asyncio.gather(
        *[classifier.call_triton(u, classifier.TRITON_URL_EDGE) for u in urls]
    )

    assert len(scores) == 6
    assert all(isinstance(s, float) for s in scores)
    assert client.post_count == 6
    assert client.peak_in_flight >= 2, "expected real overlap across six tasks"
    assert client.in_flight == 0


@pytest.mark.asyncio
async def test_call_triton_six_parallel_mixed_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    """Connection errors raise TritonUnavailableError; successes still return model scores."""
    fail = frozenset({"parallel-1.example/", "parallel-4.example/"})
    client = _ConcurrentTrackingClient(delay_s=0.03, fail_urls=fail)
    monkeypatch.setattr(classifier, "http_client", client)
    monkeypatch.setattr(classifier.tracing, "get_tracer", lambda: None)

    urls = [f"http://parallel-{i}.example" for i in range(6)]
    monkeypatch.setattr(classifier_ml, "_triton_breaker", classifier_ml._TritonBreaker())
    scores = await asyncio.gather(
        *[classifier.call_triton(u, classifier.TRITON_URL_EDGE) for u in urls],
        return_exceptions=True,
    )

    assert isinstance(scores[1], classifier_ml.TritonUnavailableError)
    assert isinstance(scores[4], classifier_ml.TritonUnavailableError)
    assert sum(1 for s in scores if isinstance(s, float)) == 4


@pytest.mark.asyncio
async def test_call_triton_six_parallel_timeout_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    """Slow responses beyond TRITON_INFER_TIMEOUT_SEC raise TritonTimeoutError."""

    class SlowClient:
        async def post(self, url: str, json=None, **_kwargs):
            await asyncio.sleep(0.7)
            r = MagicMock()
            r.status_code = 200
            r.json = MagicMock(return_value={"outputs": [{"data": [0.9]}]})
            r.aclose = AsyncMock()
            return r

    monkeypatch.setattr(classifier, "http_client", SlowClient())
    monkeypatch.setattr(classifier.tracing, "get_tracer", lambda: None)
    monkeypatch.setattr(config_mod, "TRITON_INFER_TIMEOUT_SEC", 0.3)  # default is 5.5 s, not 0.5

    with pytest.raises(classifier.TritonTimeoutError):
        await asyncio.gather(
            *[classifier.call_triton(f"http://slow-{i}.example", classifier.TRITON_URL_EDGE) for i in range(6)]
        )


@pytest.mark.asyncio
async def test_call_triton_six_parallel_heavy_releases_slots(monkeypatch: pytest.MonkeyPatch) -> None:
    """Six concurrent heavy calls with 3 GPU slots: 3 run and release, 3 find no slot.

    acquire_distributed_gpu_slot does not wait: a call that finds no free slot raises
    ``TritonUnavailableError("no_gpu_slot")`` (D14 / N-04: never a silent neutral 0.5) and does
    not count as a Triton failure for the breaker.
    """
    monkeypatch.setattr(classifier_ml._triton_breaker, "failures", 0)
    monkeypatch.setattr(classifier_ml._triton_breaker, "open_until", 0.0)
    slot_counter = {"n": 0}
    redis = MagicMock()

    async def fake_set(*_a, **_k):
        slot_counter["n"] += 1
        return slot_counter["n"] <= 3

    redis.set = AsyncMock(side_effect=fake_set)
    redis.eval = AsyncMock(return_value=1)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(config_mod, "GPU_MAX_CONCURRENT_HEAVY", 3)

    client = _ConcurrentTrackingClient(delay_s=0.04)
    monkeypatch.setattr(classifier, "http_client", client)
    monkeypatch.setattr(classifier.tracing, "get_tracer", lambda: None)

    urls = [f"http://heavy-{i}.example" for i in range(6)]
    scores = await asyncio.gather(
        *[classifier.call_triton(u, classifier.TRITON_URL_HEAVY, input_text=f"page {idx}") for idx, u in enumerate(urls)],
        return_exceptions=True,
    )

    assert len(scores) == 6
    assert client.post_count == 3          # only slot holders reach Triton
    assert redis.eval.call_count == 3      # every acquired slot is released (no leak)
    no_slot = [s for s in scores if isinstance(s, classifier_ml.TritonUnavailableError)]
    assert len(no_slot) == 3 and all(e.reason == "no_gpu_slot" for e in no_slot)
    assert classifier_ml._triton_breaker.failures == 0  # no slot is not a Triton failure
