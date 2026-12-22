"""Milvus, SentenceTransformer, Triton inference, and classify triage paths."""

import asyncio
import logging
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import datetime, timezone

import httpx
import numpy as np
from bs4 import BeautifulSoup
from pymilvus import Collection, CollectionSchema, DataType, FieldSchema, connections, utility
from sentence_transformers import SentenceTransformer

from . import config, database, tracing
from .async_runtime import create_tracked_task
from .classifier_metrics import (
    TRITON_URL_EDGE,
    TRITON_URL_HEAVY,
    _PAGE_FETCH_MAX_BYTES,
    _PAGE_FETCH_MAX_REDIRECTS,
    _PAGE_FETCH_THREADS,
    _PAGE_FETCH_TIMEOUT,
    edge_score_histogram,
    heavy_score_histogram,
    milvus_learn_counter,
    page_fetch_counter,
    swg_triton_circuit_open,
    swg_triton_timeout_total,
    swg_triton_unavailable_total,
    swg_unhandled_errors_total,
    triage_path_counter,
)
from .classifier_utils import sanitize_url_for_logging
from .auth import get_tenant_key
from .page_features import page_model_text
from .redaction import redact_text
from .url_normalize import url_model_text

logger = logging.getLogger(__name__)


def _facade():
    """Classify facade for monkeypatch-friendly indirection (tests patch ``classifier.*``)."""
    from . import classifier

    return classifier


@asynccontextmanager
async def _page_fetch_client_ctx():
    """Isolated httpx client per hop — no keep-alive across hostnames (TLS/SNI per request)."""
    limits = httpx.Limits(max_keepalive_connections=0, max_connections=4)
    client = httpx.AsyncClient(
        limits=limits,
        timeout=_PAGE_FETCH_TIMEOUT,
        follow_redirects=False,
        verify=True,
    )
    try:
        yield client
    finally:
        await client.aclose()


milvus_collection = None
# W6F LAB1-CONSOLE-SIGNIN-HANG: Milvus init runs on one dedicated thread, never the default
# executor that console sign-in shared. One init at a time per worker; callers share it (shielded,
# so a caller cut by the classify timeout does not abandon it and start another). A failed init
# opens the breaker and starts one background reconnect (1 s, backing off up to
# MILVUS_BREAKER_COOLDOWN_SECONDS); request paths skip Milvus until it succeeds.
_milvus_open_until = 0.0
_milvus_last_error: str | None = None
_milvus_init_task: asyncio.Task | None = None
_milvus_reconnect_task: asyncio.Task | None = None
_milvus_pool: ThreadPoolExecutor | None = None
_milvus_pool_lock = threading.Lock()


class MilvusUnavailableError(RuntimeError):
    """Milvus cannot answer: ``not_installed`` | ``breaker_open`` | ``connect_failed``.

    Classify maps it to the per-tenant degraded verdict: the answer the pipeline timeout gave
    while a lazy connect hung (fail-open allow, fail-closed block; never cacheable), only sooner.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason

_sentence_model: SentenceTransformer | None = None
_sentence_model_lock = threading.Lock()

async def init_sentence_model() -> None:
    """Eagerly load SentenceTransformer during app startup (see main.lifespan)."""
    global _sentence_model
    if _sentence_model is None:
        logger.info("Initializing SentenceTransformer model...")
        _sentence_model = await asyncio.to_thread(SentenceTransformer, "all-MiniLM-L6-v2")
        logger.info("SentenceTransformer model loaded successfully.")


def get_sentence_model() -> SentenceTransformer:
    """Return the loaded model; lazy-load only if startup init was skipped."""
    global _sentence_model
    if _sentence_model is None:
        with _sentence_model_lock:
            if _sentence_model is None:
                logger.warning(
                    "Sentence model was not loaded during lifespan; loading synchronously now."
                )
                _sentence_model = SentenceTransformer("all-MiniLM-L6-v2")
    return _sentence_model


async def shutdown_sentence_model() -> None:
    """Drop SentenceTransformer reference on shutdown."""
    global _sentence_model
    _sentence_model = None


async def shutdown_milvus() -> None:
    """Release the Milvus collection handle during app shutdown (best-effort)."""
    global milvus_collection
    if milvus_collection:
        try:
            await asyncio.to_thread(milvus_collection.release)
            logger.info("Milvus collection released.")
        except Exception as e:
            logger.error("Failed to release Milvus collection: %s", e)


def milvus_installed() -> bool:
    """Milvus ships with module ``ai-heavy`` (compose profile ``mod-ai-heavy``): off on Lite/Community."""
    try:
        from .modules import module_enabled

        return bool(module_enabled("ai-heavy"))
    except Exception:
        logger.warning("module_enabled(ai-heavy) failed; treating Milvus as installed", exc_info=True)
        return True


def _milvus_breaker_open() -> bool:
    if time.monotonic() < _milvus_open_until:
        return True
    task = _milvus_reconnect_task
    return task is not None and not task.done()


def milvus_unavailable_reason() -> str | None:
    """Why Milvus cannot answer now without trying (``not_installed`` / ``breaker_open``), else None."""
    if milvus_collection is not None:
        return None
    if not milvus_installed():
        return "not_installed"
    if _milvus_breaker_open():
        return "breaker_open"
    return None


def milvus_last_error() -> str | None:
    """Last connect/load error (health detail); None once connected."""
    return _milvus_last_error


def _milvus_executor() -> ThreadPoolExecutor:
    """One thread for Milvus init: a hung connect can hold at most this thread, never the default pool."""
    global _milvus_pool
    if _milvus_pool is None:
        with _milvus_pool_lock:
            if _milvus_pool is None:
                _milvus_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="milvus-init")
    return _milvus_pool


async def _on_milvus_thread(fn):
    return await asyncio.get_running_loop().run_in_executor(_milvus_executor(), fn)


async def _milvus_try_init() -> bool:
    """One short connect + collection load. Logs and returns False on failure (no raise)."""
    global _milvus_last_error
    try:
        await init_milvus(max_retries=1, connect_timeout=config.MILVUS_CONNECT_TIMEOUT_SECONDS)
    except Exception as exc:
        _milvus_last_error = (str(exc) or type(exc).__name__)[:200]
        logger.warning(
            "Milvus unavailable (%s); similarity skipped, next try in %.0f s",
            _milvus_last_error,
            config.MILVUS_BREAKER_COOLDOWN_SECONDS,
        )
        return False
    if milvus_collection is None:
        return False
    _milvus_last_error = None
    return True


def _open_milvus_breaker() -> None:
    global _milvus_open_until, _milvus_reconnect_task
    _milvus_open_until = time.monotonic() + config.MILVUS_BREAKER_COOLDOWN_SECONDS
    task = _milvus_reconnect_task
    if task is None or task.done():
        _milvus_reconnect_task = create_tracked_task(_milvus_reconnect_loop(), name="milvus-reconnect")


_MILVUS_RECONNECT_FIRST_DELAY = 1.0
_MILVUS_RECONNECT_BACKOFF = 1.5
_milvus_sleep = asyncio.sleep  # tests drive a fake clock through this


async def _milvus_reconnect_loop() -> None:
    """The single background reconnect: one short try after 1 s, then backing off x1.5 up to the
    cool-down, until Milvus answers (review P3: a Milvus still starting is used within seconds).
    Request paths skip Milvus while this task runs."""
    global _milvus_open_until
    delay = _MILVUS_RECONNECT_FIRST_DELAY
    while milvus_collection is None and milvus_installed():
        wait = min(delay, config.MILVUS_BREAKER_COOLDOWN_SECONDS)
        _milvus_open_until = time.monotonic() + wait
        await _milvus_sleep(wait)
        if await _milvus_try_init():
            _milvus_open_until = 0.0
            logger.info("Milvus reconnected; similarity search back on")
            return
        delay *= _MILVUS_RECONNECT_BACKOFF


async def _milvus_request_init() -> bool:
    ok = await _milvus_try_init()
    if not ok:
        _open_milvus_breaker()
    return ok


async def ensure_milvus() -> None:
    """Connect and load Milvus on first use (``LAZY_MILVUS_INIT``), bounded for request paths.

    Raises:
        MilvusUnavailableError: not installed in this profile, breaker open, or this connect failed.
    """
    global _milvus_init_task
    if milvus_collection is not None:
        return
    reason = milvus_unavailable_reason()
    if reason:
        raise MilvusUnavailableError(reason)
    loop = asyncio.get_running_loop()
    task = _milvus_init_task
    if task is None or task.done() or task.get_loop() is not loop:
        task = _milvus_init_task = loop.create_task(_milvus_request_init(), name="milvus-lazy-init")
    if not await asyncio.shield(task):
        raise MilvusUnavailableError("connect_failed")


def _require_milvus() -> None:
    """Milvus-only path: fail before embedding when Milvus cannot answer (same degraded verdict)."""
    reason = milvus_unavailable_reason()
    if reason:
        raise MilvusUnavailableError(reason)


async def init_milvus(*, max_retries: int = 30, connect_timeout: float | None = None):
    """Connect to Milvus, create ``page_embeddings`` collection if missing, and load it.

    Eager start-up (``LAZY_MILVUS_INIT=false``) keeps the 30-try loop; request paths pass
    ``max_retries=1`` and a short ``connect_timeout`` (see ``ensure_milvus``). No-op when Milvus
    is not installed in this profile.

    Side effects:
        Sets ``milvus_collection``; may ``logger.error('Milvus connect failed; similarity path disabled')`` when connection fails after retries.

    Raises:
        Propagates Milvus errors from the final connection attempt.
    """
    global milvus_collection
    if not milvus_installed():
        logger.info("Milvus not installed in this profile (module ai-heavy off); similarity search off")
        return

    connect_kwargs = {} if connect_timeout is None else {"timeout": connect_timeout}

    def connect_milvus():
        """Blocking Milvus TCP connect with retries (runs on the Milvus init thread)."""
        for attempt in range(max_retries):
            try:
                connections.connect("default", host="milvus", port="19530", **connect_kwargs)
                return True
            except Exception:
                if attempt == max_retries - 1:
                    logger.exception("Failed to connect to Milvus on final attempt")
                    raise
                time.sleep(2)
        return False

    connected = await _on_milvus_thread(connect_milvus)
    if not connected:
        logger.error("Failed to connect to Milvus. Exiting startup.")
        logger.error('Milvus connect failed; similarity path disabled')

    collection_name = "page_embeddings"

    def _schema_with_tenant():
        fields = [
            FieldSchema(name="id", dtype=DataType.INT64, is_primary=True, auto_id=True),
            FieldSchema(name="embedding", dtype=DataType.FLOAT_VECTOR, dim=384),
            FieldSchema(name="label", dtype=DataType.VARCHAR, max_length=50),
            FieldSchema(name="timestamp", dtype=DataType.INT64),
            FieldSchema(name="tenant_id", dtype=DataType.VARCHAR, max_length=128),
        ]
        schema = CollectionSchema(fields, description="Phishing detection")
        collection = Collection(collection_name, schema)
        collection.create_index(
            "embedding",
            {"metric_type": "IP", "index_type": "IVF_FLAT", "params": {"nlist": 128}},
        )
        return collection

    def setup_collection():
        """Create or load the ``page_embeddings`` collection (blocking, thread pool)."""
        global milvus_collection
        if not utility.has_collection(collection_name):
            return _schema_with_tenant()
        collection = Collection(collection_name)
        names = [getattr(f, "name", "") for f in collection.schema.fields]
        if "tenant_id" not in names:
            n = int(getattr(collection, "num_entities", 0) or 0)
            if n == 0:
                utility.drop_collection(collection_name)
                logger.info("Milvus empty legacy collection recreated with tenant_id")
                return _schema_with_tenant()
            logger.warning("Milvus legacy schema without tenant_id (%s rows); search unscoped until founder keep/purge", n)
        return collection

    collection = await _on_milvus_thread(setup_collection)
    await _on_milvus_thread(collection.load)
    milvus_collection = collection  # published only once loaded
    logger.info("Milvus connected and collection loaded.")


def _parse_and_redact_html(raw_html: str) -> str:
    """Extract visible text from HTML and run PII redaction."""
    soup = BeautifulSoup(raw_html, "html.parser")
    for script in soup(["script", "style"]):
        script.decompose()
    extracted = soup.get_text(separator=" ", strip=True)
    return redact_text(extracted)


_page_fetch_clamp_logged: tuple[float, float] | None = None


def page_fetch_deadline_seconds() -> float:
    """The page-fetch deadline in force: ``PAGE_FETCH_TOTAL_SECONDS``, never above the budget the
    pipeline leaves (``max(1.0, pipeline - page model - 0.5)``). A smaller explicit value is kept; a
    larger one is clamped (logged once per value), so it cannot reopen the pipeline timeout."""
    global _page_fetch_clamp_logged
    configured = config.PAGE_FETCH_TOTAL_SECONDS
    budget = max(1.0, config.CLASSIFY_PIPELINE_TIMEOUT_SECONDS - config.TRITON_INFER_TIMEOUT_SEC - 0.5)
    if configured <= budget:
        return configured
    if _page_fetch_clamp_logged != (configured, budget):
        _page_fetch_clamp_logged = (configured, budget)
        logger.warning(
            "PAGE_FETCH_TOTAL_SECONDS=%.1f is above the %.1f s the classify pipeline leaves the page "
            "fetch (CLASSIFY_PIPELINE_TIMEOUT_SECONDS - TRITON_INFER_TIMEOUT_SEC - 0.5); using %.1f s",
            configured,
            budget,
            budget,
        )
    return budget


class _PageFetchBusy(RuntimeError):
    """Every page-fetch thread is taken (stalled lookups): this page is "could not check"."""


_page_fetch_pool: ThreadPoolExecutor | None = None
_page_fetch_pool_lock = threading.Lock()
_page_fetch_slots = threading.BoundedSemaphore(_PAGE_FETCH_THREADS)


def _page_fetch_executor() -> ThreadPoolExecutor:
    """W6-GREYBAND R2: page-fetch DNS pin and text extraction run here, never on the default executor
    console sign-in shares; a lookup cut by the deadline keeps its thread until the resolver gives up."""
    global _page_fetch_pool
    if _page_fetch_pool is None:
        with _page_fetch_pool_lock:
            if _page_fetch_pool is None:
                _page_fetch_pool = ThreadPoolExecutor(max_workers=_PAGE_FETCH_THREADS, thread_name_prefix="page-fetch")
    return _page_fetch_pool


async def _on_page_fetch_thread(fn, *args):
    """Run ``fn`` on a page-fetch thread; ``_PageFetchBusy`` at once when all are taken (no queue).

    The slot is held until ``fn`` returns, not until the caller stops waiting, so a stalled lookup
    keeps counting against the bound."""
    if not _page_fetch_slots.acquire(blocking=False):
        raise _PageFetchBusy()

    def run():
        try:
            return fn(*args)
        finally:
            _page_fetch_slots.release()

    try:
        fut = _page_fetch_executor().submit(run)
    except BaseException:
        _page_fetch_slots.release()
        raise
    # Cancelled before it started (never ran ``run``): give the slot back here.
    fut.add_done_callback(lambda f: f.cancelled() and _page_fetch_slots.release())
    return await asyncio.wrap_future(fut)


async def fetch_page_text(url: str) -> str:
    """Fetch page body (capped size), parse text, redact PII; empty string on SSRF/block/errors.

    W6-GREYBAND-DIAG: the whole fetch (every hop, its DNS, the body, the text extraction) ends by
    ``page_fetch_deadline_seconds()``, so the page model keeps its budget inside the classify
    pipeline timeout. Past it the page is "could not check" (empty string) like any failed fetch;
    the grey-band caller then decides on the edge score alone (RBI), never a pipeline timeout.
    """
    deadline = page_fetch_deadline_seconds()
    try:
        return await asyncio.wait_for(_fetch_page_text_hops(url), timeout=deadline)
    except asyncio.TimeoutError:
        logger.warning(
            "Page fetch passed its %.1f s deadline for URL: %s",
            deadline,
            sanitize_url_for_logging(url),
        )
        page_fetch_counter.labels(result="deadline").inc()
        return ""


async def _fetch_page_text_hops(url: str) -> str:
    """``fetch_page_text`` without the total deadline.

    Follows a small number of redirects with resolve→validate→pin on every hop (S-5).
    Auto-follow without that check would let ``Location: http://169.254.169.254/`` bypass
    the guard; connecting to the pinned peer prevents DNS TOCTOU on the HTTP client.
    """
    if not config.CLASSIFY_FETCH_PAGE_TEXT:
        page_fetch_counter.labels(result="disabled").inc()
        return ""

    from urllib.parse import urljoin

    current = (url or "").strip()
    if not current:
        page_fetch_counter.labels(result="empty").inc()
        return ""

    try:
        for _hop in range(_PAGE_FETCH_MAX_REDIRECTS + 1):
            pinned = await _on_page_fetch_thread(_facade().build_pinned_page_fetch_request, current)
            if pinned is None:
                logger.warning(
                    "SSRF blocked: Attempted to fetch internal/reserved URL: %s",
                    sanitize_url_for_logging(current),
                )
                page_fetch_counter.labels(result="ssrf" if current == url else "redirect_ssrf").inc()
                return ""

            pinned_url, pin_headers, pin_extensions = pinned
            content_chunks: list[bytes] = []
            bytes_read = 0
            follow_redirect = False
            async with _page_fetch_client_ctx() as pin_client:
                async with pin_client.stream(
                    "GET",
                    pinned_url,
                    headers=pin_headers,
                    extensions=pin_extensions,
                    timeout=_PAGE_FETCH_TIMEOUT,
                    follow_redirects=False,
                ) as response:
                    status = int(getattr(response, "status_code", 200) or 200)
                    if 300 <= status < 400:
                        headers = getattr(response, "headers", {}) or {}
                        loc = (headers.get("location") or headers.get("Location") or "").strip()
                        if not loc:
                            page_fetch_counter.labels(result="empty").inc()
                            return ""
                        current = urljoin(current, loc)
                        follow_redirect = True
                    else:
                        async for chunk in response.aiter_bytes():
                            content_chunks.append(chunk)
                            bytes_read += len(chunk)
                            if bytes_read > _PAGE_FETCH_MAX_BYTES:
                                logger.warning(
                                    "Page fetch truncated at %d bytes for URL: %s",
                                    _PAGE_FETCH_MAX_BYTES,
                                    sanitize_url_for_logging(current),
                                )
                                break

            if follow_redirect:
                continue

            raw_html = b"".join(content_chunks).decode("utf-8", errors="ignore")

            def _page_input(html: str) -> str:
                return redact_text(page_model_text(html))[:2000]

            text = await _on_page_fetch_thread(_page_input, raw_html)
            page_fetch_counter.labels(result="ok" if text else "empty").inc()
            return text

        page_fetch_counter.labels(result="empty").inc()
        return ""
    except _PageFetchBusy:
        logger.warning("Page fetch threads all busy; could not check URL: %s", sanitize_url_for_logging(url))
        page_fetch_counter.labels(result="busy").inc()
        return ""
    except httpx.TimeoutException:
        logger.warning("Timeout fetching page text for URL: %s", sanitize_url_for_logging(url))
        page_fetch_counter.labels(result="timeout").inc()
        return ""
    except Exception:
        logger.warning(
            "Failed to fetch page text for URL: %s",
            sanitize_url_for_logging(url),
            exc_info=True,
        )
        page_fetch_counter.labels(result="error").inc()
        return ""


# ---------- Triton inference ----------
class MilvusInsertError(Exception):
    """Raised when a confirmed-learn Milvus write fails (S-6)."""


class TritonTimeoutError(Exception):
    """Raised when Triton inference exceeds the classify-path timeout."""


class TritonUnavailableError(TritonTimeoutError):
    """Triton unreachable, erroring, or circuit open.

    Subclasses ``TritonTimeoutError`` so every caller that already turns a timeout into the
    per-tenant degraded verdict handles an outage the same way — never a synthetic score
    (the old 0.35/0.4/0.5 values silently meant allow or RBI).
    """

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


# ai-lite answered 429 (no page-model slot within AI_LITE_HEAVY_WAIT_SEC): fail-closed like any outage,
# but not a breaker failure, and AiChecksFailing / Health leave it out (AiPageModelBusy shows it).
AI_BUSY = "ai_busy"


def _is_ai_lite_busy(response: httpx.Response) -> bool:
    """True only for ai-lite's busy answer: a JSON body with ``reason`` == ``ai_busy`` (ai-lite main.BUSY_REASON)."""
    try:
        body = response.json()
    except ValueError:
        return False
    return isinstance(body, dict) and body.get("reason") == AI_BUSY


class _TritonBreaker:
    """Per-worker breaker: open after N consecutive failures, half-open after a cool-down."""

    def __init__(self) -> None:
        self.failures = 0
        self.open_until = 0.0

    def check(self) -> None:
        if self.open_until and time.monotonic() < self.open_until:
            raise TritonUnavailableError("circuit_open")
        if self.open_until:
            # Cool-down over: allow one trial call (half-open); next failure re-opens at once.
            self.open_until = 0.0
            self.failures = config.TRITON_BREAKER_FAILURES - 1
            swg_triton_circuit_open.set(0)

    def success(self) -> None:
        self.failures = 0

    def failure(self) -> None:
        self.failures += 1
        if self.failures >= config.TRITON_BREAKER_FAILURES:
            self.open_until = time.monotonic() + config.TRITON_BREAKER_OPEN_SECONDS
            swg_triton_circuit_open.set(1)
            logger.warning(
                "Triton circuit open for %.0fs after %d consecutive failures",
                config.TRITON_BREAKER_OPEN_SECONDS,
                self.failures,
            )


_triton_breaker = _TritonBreaker()


def _triton_score_from_response(response: httpx.Response) -> float:
    """Parse first output tensor value from Triton JSON; raise when Triton cannot score."""
    if response.status_code == 429 and _is_ai_lite_busy(response):
        # W6F AI-WEIGHTS R3/R3e: ai-lite has no page-model slot free in time. Capacity, not a failure.
        # Any other 429 (real Triton, a proxy) is a failure below: breaker, AiChecksFailing.
        raise TritonUnavailableError(AI_BUSY)
    if response.status_code >= 400:
        raise TritonUnavailableError(f"http_{response.status_code}")
    res = response.json()
    if "outputs" in res and res["outputs"]:
        return res["outputs"][0]["data"][0]
    raise TritonUnavailableError("bad_response")


async def acquire_distributed_gpu_slot() -> tuple[int | None, str | None]:
    """Try to claim one Redis-backed heavy-inference slot; returns ``(index, token)`` or ``(None, None)``."""
    token = __import__("secrets").token_urlsafe(8)
    try:
        for slot_idx in range(config.GPU_MAX_CONCURRENT_HEAVY):
            key = get_tenant_key(f"swg:gpu_slot:{slot_idx}")
            acquired = await database.redis_client.set(key, token, ex=config.GPU_SLOT_TTL_SECONDS, nx=True)
            if acquired:
                return slot_idx, token
        return None, None
    except Exception:
        logger.warning("Failed to acquire distributed GPU slot", exc_info=True)
        return None, None


async def release_distributed_gpu_slot(slot_idx: int | None, token: str | None):
    """Release a heavy GPU slot only when the holder token still matches (best-effort)."""
    if slot_idx is None or token is None:
        return
    key = get_tenant_key(f"swg:gpu_slot:{slot_idx}")
    try:
        await database.redis_client.eval(
            "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end",
            1,
            key,
            token,
        )
    except Exception:
        logger.warning("Failed to release GPU slot %s", slot_idx, exc_info=True)


async def call_triton(url: str, model_url: str, input_text: str = None) -> float:
    """POST to Triton infer endpoint; acquire GPU slot for heavy model.

    Raises:
        TritonTimeoutError: When inference exceeds ``TRITON_INFER_TIMEOUT_SEC``.
        TritonUnavailableError: Triton unreachable, HTTP error, bad response, circuit open, or no
            heavy GPU slot (D14: never a silent neutral 0.5 — it averaged real scores down).
    """
    _triton_breaker.check()
    if input_text is not None:
        payload_text = input_text
    elif model_url == TRITON_URL_EDGE:
        payload_text = url_model_text(url) or url
    else:
        payload_text = url
    data = [[payload_text]]
    payload = {
        "inputs": [
            {
                "name": "input",
                "shape": [1, 1],
                "datatype": "BYTES",
                "data": data,
            }
        ]
    }
    slot_idx = None
    slot_token = None
    if model_url == TRITON_URL_HEAVY:
        slot_idx, slot_token = await acquire_distributed_gpu_slot()
        if slot_idx is None:
            # Not a Triton failure: do not trip the breaker.
            swg_unhandled_errors_total.labels(component="triton_heavy_no_slot").inc()
            swg_triton_unavailable_total.labels(reason="no_gpu_slot").inc()
            logger.warning("Heavy Triton has no GPU slot for url=%s", sanitize_url_for_logging(url))
            raise TritonUnavailableError("no_gpu_slot")
    response = None
    try:
        safe_url = sanitize_url_for_logging(url)
        async def do_inference():
            """POST to Triton with optional OTel span; returns parsed score."""
            nonlocal response
            tracer = tracing.get_tracer()
            if tracer:
                with tracer.start_as_current_span("triton_inference") as span:
                    span.set_attribute("triton.model_url", model_url)
                    span.set_attribute("request.url", safe_url)
                    response = await _facade().http_client.post(model_url, json=payload)
                    span.set_attribute("http.status_code", response.status_code)
                    return _triton_score_from_response(response)
            response = await _facade().http_client.post(model_url, json=payload)
            return _triton_score_from_response(response)

        score = await asyncio.wait_for(do_inference(), timeout=config.TRITON_INFER_TIMEOUT_SEC)
        _triton_breaker.success()
        return score
    except asyncio.TimeoutError:
        _triton_breaker.failure()
        swg_triton_timeout_total.inc()
        safe_url = sanitize_url_for_logging(url)
        logger.warning("Triton timeout for url=%s", safe_url)
        raise TritonTimeoutError()
    except TritonUnavailableError as exc:
        if exc.reason != AI_BUSY:  # busy is capacity: opening the breaker would fail every AI check
            _triton_breaker.failure()
        swg_triton_unavailable_total.labels(reason=exc.reason).inc()
        logger.warning("Triton unavailable (%s) for url=%s", exc.reason, sanitize_url_for_logging(url))
        raise
    except (httpx.ConnectError, ConnectionRefusedError, OSError) as exc:
        _triton_breaker.failure()
        swg_triton_unavailable_total.labels(reason="unreachable").inc()
        logger.warning("Triton unreachable for url=%s: %s", sanitize_url_for_logging(url), exc)
        raise TritonUnavailableError("unreachable") from exc
    except Exception as exc:
        _triton_breaker.failure()
        swg_unhandled_errors_total.labels(component="triton_infer").inc()
        swg_triton_unavailable_total.labels(reason="error").inc()
        logger.exception("Triton call failed for URL: %s", sanitize_url_for_logging(url))
        raise TritonUnavailableError("error") from exc
    finally:
        if response is not None:
            await response.aclose()
        if model_url == TRITON_URL_HEAVY:
            await release_distributed_gpu_slot(slot_idx, slot_token)


def get_verdict(score: float) -> str:
    """Map final score to ``allow``, ``rbi``, or ``block`` using DistilBERT cuts."""
    if score < config.EDGE_FETCH_BELOW:
        return "allow"
    if score < config.EDGE_BLOCK_AT:
        return "rbi"
    return "block"
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def _safe_tenant(tenant_id: str | None) -> str:
    t = (tenant_id or "global").strip() or "global"
    if not _TENANT_RE.fullmatch(t):
        return "global"
    return t


def _milvus_has_tenant_field() -> bool:
    col = milvus_collection
    if col is None:
        return False
    schema = getattr(col, "schema", None)
    fields = getattr(schema, "fields", None) or []
    return any(getattr(f, "name", "") == "tenant_id" for f in fields)


async def milvus_search_async(embedding: np.ndarray, tenant_id: str = "global") -> float:
    """Nearest-neighbor search for phishing label similarity; 0.0 on timeout/error."""
    await ensure_milvus()
    tenant = _safe_tenant(tenant_id)

    def search():
        """Blocking Milvus ANN search; returns max phishing similarity score."""
        kwargs = dict(
            data=[embedding.tolist()],
            anns_field="embedding",
            param={"metric_type": "IP", "params": {"nprobe": 10}},
            limit=3,
            output_fields=["label"],
        )
        if _milvus_has_tenant_field():
            kwargs["expr"] = f'tenant_id == "{tenant}"'
        results = milvus_collection.search(**kwargs, timeout=2.0)
        if results and results[0]:
            return max([hit.distance for hit in results[0] if hit.entity.get("label") == "phishing"], default=0.0)
        return 0.0

    tracer = tracing.get_tracer()
    try:
        if tracer:
            with tracer.start_as_current_span("milvus_search"):
                return await asyncio.wait_for(asyncio.to_thread(search), timeout=2.0)
        return await asyncio.wait_for(asyncio.to_thread(search), timeout=2.0)
    except asyncio.TimeoutError:
        logger.error("Milvus search timed out")
        return 0.0
    except Exception:
        logger.exception("Milvus search failed")
        return 0.0


async def milvus_insert_async(embedding: np.ndarray, label: str, tenant_id: str = "global") -> None:
    """Insert embedding row into Milvus (D13: only from confirmed-learn helpers).

    Raises ``MilvusInsertError`` on failure so confirmed-learn paths report ``error``
    instead of ``inserted`` (S-6).
    """
    if config.MILVUS_INSERTS_DISABLED:
        logger.info("Milvus insert skipped (MILVUS_INSERTS_DISABLED=1) label=%s", label)
        return

    if milvus_collection is None:
        raise MilvusInsertError("collection_unavailable")

    tenant = _safe_tenant(tenant_id)

    def insert():
        """Blocking Milvus insert + flush for one embedding row."""
        ts = int(datetime.now(timezone.utc).timestamp())
        if _milvus_has_tenant_field():
            milvus_collection.insert([[embedding.tolist()], [label], [ts], [tenant]])
        else:
            milvus_collection.insert([[embedding.tolist()], [label], [ts]])
        milvus_collection.flush()

    tracer = tracing.get_tracer()
    try:
        if tracer:
            with tracer.start_as_current_span("milvus_insert") as span:
                span.set_attribute("milvus.label", label)
                await asyncio.wait_for(asyncio.to_thread(insert), timeout=2.0)
                return
        await asyncio.wait_for(asyncio.to_thread(insert), timeout=2.0)
    except asyncio.TimeoutError:
        raise MilvusInsertError("timeout") from None
    except MilvusInsertError:
        raise
    except Exception as exc:
        raise MilvusInsertError("insert_failed") from exc


async def milvus_learn_from_confirmed_block(url: str, *, source: str, tenant_id: str = "global") -> dict:
    """D13: embed page text and insert as phishing only after human confirmation.

    ``source`` is audited by the caller (``appeal_deny`` / ``admin_confirm_block``).
    Returns a small status dict; never raises to the admin path on fetch/Milvus failure.
    """
    safe = sanitize_url_for_logging(url)
    if config.MILVUS_INSERTS_DISABLED:
        logger.info("Milvus confirmed-learn skipped (MILVUS_INSERTS_DISABLED=1) source=%s url=%s", source, safe)
        milvus_learn_counter.labels(result="skipped").inc()
        return {"status": "skipped", "reason": "inserts_disabled", "source": source}
    page_text = await fetch_page_text(url)
    if not page_text:
        logger.info("Milvus confirmed-learn skipped (empty page text) source=%s url=%s", source, safe)
        milvus_learn_counter.labels(result="skipped").inc()
        return {"status": "skipped", "reason": "empty_page_text", "source": source}
    try:
        embedding = await generate_embedding(page_text)
        await milvus_insert_async(embedding, "phishing", tenant_id=tenant_id)
    except MilvusInsertError as exc:
        milvus_learn_counter.labels(result="error").inc()
        logger.error(
            "Milvus confirmed-learn insert failed source=%s url=%s reason=%s",
            source,
            safe,
            exc.args[0] if exc.args else "insert_failed",
        )
        return {"status": "error", "source": source, "reason": "milvus_insert_failed"}
    except Exception:
        milvus_learn_counter.labels(result="error").inc()
        logger.exception("Milvus confirmed-learn failed source=%s url=%s", source, safe)
        return {"status": "error", "source": source}
    logger.info("Milvus confirmed-learn inserted source=%s url=%s", source, safe)
    milvus_learn_counter.labels(result="inserted").inc()
    return {"status": "inserted", "source": source}


async def generate_embedding(text: str) -> np.ndarray:
    """L2-normalized SentenceTransformer embedding for page text (thread pool)."""
    def encode():
        """Blocking SentenceTransformer encode + L2 normalize."""
        emb = get_sentence_model().encode(text, convert_to_numpy=True)
        return emb / np.linalg.norm(emb)

    return await asyncio.to_thread(encode)


# ---------- Triage paths ----------
async def slow_path_milvus_only(edge_score: float, url: str, tenant_id: str = "global") -> float:
    """Grey-zone path: page fetch + Milvus similarity only (no heavy Triton)."""
    triage_path_counter.labels(path="milvus_only").inc()
    page_text = await fetch_page_text(url)
    if not page_text:
        return edge_score
    _require_milvus()
    embedding = await generate_embedding(page_text)
    max_phish_sim = await milvus_search_async(embedding, tenant_id=tenant_id)
    safe_url = sanitize_url_for_logging(url)
    logger.info("[Milvus-Only] URL: %s | Max Similarity: %.4f", safe_url, max_phish_sim)
    final_score = max(edge_score, max_phish_sim * 1.2)
    return min(final_score, 1.0)


async def slow_path_full_parallel(edge_score: float, url: str, tenant_id: str = "global") -> tuple[float, float | None]:
    """Mid-score path: heavy Triton + Milvus in parallel (D13: no automatic Milvus insert)."""
    triage_path_counter.labels(path="full_parallel").inc()
    page_text = await fetch_page_text(url)
    if not page_text:
        return edge_score, None

    async def heavy_with_semaphore():
        """Run heavy Triton inference (GPU slot acquired inside ``call_triton``)."""
        return await call_triton(url, TRITON_URL_HEAVY, input_text=page_text)

    async def embed_and_milvus():
        """Embed page text and return Milvus phishing similarity (search only).

        W6F review P2: Milvus unavailable (not installed / breaker open / connect failed) is
        "no similarity boost" (0.0), as a failed search always was; heavy still decides.
        """
        reason = milvus_unavailable_reason()
        if reason:
            logger.debug("[Full-Parallel] Milvus %s; heavy decides without similarity", reason)
            return 0.0
        embedding = await generate_embedding(page_text)
        try:
            return await milvus_search_async(embedding, tenant_id=tenant_id)
        except MilvusUnavailableError as exc:
            logger.debug("[Full-Parallel] Milvus %s; heavy decides without similarity", exc.reason)
            return 0.0

    heavy_score, max_phish_sim = await asyncio.gather(
        heavy_with_semaphore(),
        embed_and_milvus(),
    )
    safe_url = sanitize_url_for_logging(url)
    logger.info(
        "[Full-Parallel] URL: %s | Heavy: %.4f | Milvus Sim: %.4f",
        safe_url,
        heavy_score,
        max_phish_sim,
    )
    ai_score = (edge_score + heavy_score) / 2
    if max_phish_sim > 0.8:
        ai_score = min(ai_score + 0.3, 1.0)
    return ai_score, heavy_score


async def _apply_edge_score_triage(
    edge_score: float,
    url: str,
    safe_url: str,
    tenant_id: str = "global",
) -> tuple[float, float | None, str | None, bool]:
    """
    Map edge Triton score to allow, Milvus-only, full parallel, or direct-block paths.

    Returns ``(final_score, heavy_score, page_text, milvus_only_path_taken)``.
    """
    clf = _facade()
    final_score = edge_score
    heavy_score = None
    page_text = None
    milvus_only_path_taken = False

    fetch_below = config.EDGE_FETCH_BELOW
    block_at = config.EDGE_BLOCK_AT
    if edge_score < fetch_below:
        triage_path_counter.labels(path="direct_allow").inc()
        logger.info("[Direct Allow] Edge score < %.4f for %s", fetch_below, safe_url)
    elif edge_score >= block_at:
        triage_path_counter.labels(path="direct_block").inc()
        logger.info("[Direct Block] Edge score >= %.4f for %s", block_at, safe_url)
        # D13: do not auto-insert into Milvus on AI block; learn only on admin confirm / appeal deny.
    elif not config.HEAVY_AI_IN_DECISION:
        logger.info("[Milvus-Only Path] Edge score %.4f for %s (heavy_ai out of decision)", edge_score, safe_url)
        milvus_only_path_taken = True
        final_score = await clf.slow_path_milvus_only(edge_score, url, tenant_id=tenant_id)
    else:
        logger.info("[Full Parallel Path] Edge score %.4f for %s", edge_score, safe_url)
        final_score, heavy_score = await clf.slow_path_full_parallel(edge_score, url, tenant_id=tenant_id)

    return final_score, heavy_score, page_text, milvus_only_path_taken

