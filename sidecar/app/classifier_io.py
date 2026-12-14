"""HTTP client, Redis circuit wrapper, block HTML (re-exported from ``block_page``), Goblin hop, Mongo logging, classify timing."""

import asyncio
import contextlib
import inspect
import json
import logging
import os
import re
import time
import urllib.parse
from collections import deque
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx
from fastapi import Request
from starlette.responses import JSONResponse

try:
    from circuit_breaker import CIRCUIT_OPEN
    from app.redis_call import RedisCircuitOpenError, RedisUnavailableError, redis_call as _redis_call_impl
except ImportError:
    from sidecar.circuit_breaker import CIRCUIT_OPEN
    from sidecar.app.redis_call import RedisCircuitOpenError, RedisUnavailableError, redis_call as _redis_call_impl

from .auth import get_tenant_id, get_tenant_key
from . import config, database
# Block and license pages live in block_page (W2-C); re-exported for policy/service.py (via the
# classifier facade), warn_proceed.py and licensing/guard.py.
from .block_page import (  # noqa: F401
    _ENVOY_WASM_SERVICE_SUB,
    _appeal_identity_for_block,
    _block_payload,
    _strip_bearer_jwt,
    build_block_page_html,
    build_license_fault_page_html,
)
from .redaction import redact_text
from .classifier_utils import matches_wildcard, sanitize_url_for_logging
from .policy_set_scan import find_set_member_matching

logger = logging.getLogger(__name__)

http_client: httpx.AsyncClient = None

_MONGO_BATCH_MAX = 50
_MONGO_FLUSH_SEC = 0.25
_mongo_queue: asyncio.Queue[dict] | None = None
_mongo_flusher_task: asyncio.Task | None = None


def _mongo_queue_ready() -> asyncio.Queue[dict]:
    global _mongo_queue
    if _mongo_queue is None:
        _mongo_queue = asyncio.Queue(maxsize=10_000)
    return _mongo_queue


async def _flush_mongo_batch(batch: list[dict]) -> None:
    if not batch or database.mongo_collection is None:
        return
    try:
        if hasattr(database.mongo_collection, "insert_many"):
            await database.mongo_collection.insert_many(batch)
        else:
            for doc in batch:
                await database.mongo_collection.insert_one(doc)
    except Exception:
        logger.warning("Failed to flush Mongo batch (%s docs)", len(batch), exc_info=True)


async def _mongo_flusher_loop() -> None:
    queue = _mongo_queue_ready()
    pending: deque[dict] = deque()
    while True:
        try:
            doc = await asyncio.wait_for(queue.get(), timeout=_MONGO_FLUSH_SEC)
            pending.append(doc)
            while pending and len(pending) < _MONGO_BATCH_MAX:
                try:
                    pending.append(queue.get_nowait())
                except asyncio.QueueEmpty:
                    break
        except asyncio.TimeoutError:
            pass
        if pending:
            batch = list(pending)
            pending.clear()
            await _flush_mongo_batch(batch)


def ensure_mongo_log_flusher() -> None:
    """Start background Mongo batch writer (idempotent)."""
    global _mongo_flusher_task
    if _mongo_flusher_task is None or _mongo_flusher_task.done():
        _mongo_flusher_task = asyncio.create_task(_mongo_flusher_loop())


async def _enqueue_mongo_doc(doc: dict) -> None:
    ensure_mongo_log_flusher()
    try:
        _mongo_queue_ready().put_nowait(doc)
    except asyncio.QueueFull:
        await _flush_mongo_batch([doc])

class _ClassifyPhaseTimer:
    """``perf_counter`` deltas between marks in ``/classify`` when ``LOG_CLASSIFY_TIMING=1``."""

    __slots__ = ("_t0", "_last", "phases")

    def __init__(self) -> None:
        """Start timing from construction and initialize the phase map."""
        self._t0 = time.perf_counter()
        self._last = self._t0
        self.phases: dict[str, float] = {}

    def mark(self, name: str) -> None:
        """Record elapsed seconds since the previous mark under ``name``."""
        now = time.perf_counter()
        self.phases[name] = round(now - self._last, 6)
        self._last = now

    def emit(self, outcome: str, *, url: str, mongo_background_scheduled: bool) -> None:
        """Log structured JSON timing when ``LOG_CLASSIFY_TIMING`` is enabled."""
        payload = {
            "msg": "classify_timing",
            "outcome": outcome,
            "total_handler_s": round(time.perf_counter() - self._t0, 6),
            "phases_s": dict(self.phases),
            "host": (urlparse(url).hostname or "")[:128],
            "mongo_background_scheduled": mongo_background_scheduled,
        }
        logger.info("Classify timing: %s", json.dumps(payload, separators=(",", ":")))


def _timing_mark(timer: _ClassifyPhaseTimer | None, phase: str) -> None:
    """Record a phase boundary when ``LOG_CLASSIFY_TIMING`` is enabled."""
    if timer:
        timer.mark(phase)


def _timing_emit(
    timer: _ClassifyPhaseTimer | None,
    outcome: str,
    *,
    url: str,
    mongo_background_scheduled: bool,
) -> None:
    """Emit a structured timing log line for classify profiling."""
    if timer:
        timer.emit(outcome, url=url, mongo_background_scheduled=mongo_background_scheduled)


def _client_ip_from_request(
    request: Request,
    body_client_ip: str | None = None,
    *,
    wasm_data_plane: bool = False,
) -> str | None:
    """Best-effort client IP for Mongo audit (trusted-proxy + Wasm data-plane body)."""
    from .http_client_ip import _parse_ip, _trusted_proxy_peers, _xff_rightmost_client_ip, client_ip_for_rate_limit

    ip = client_ip_for_rate_limit(request)
    peer_host = ""
    try:
        peer_host = request.client.host if request.client else ""
    except Exception:
        peer_host = ""
    xfwd = request.headers.get("x-forwarded-for") or request.headers.get("X-Forwarded-For")

    if wasm_data_plane:
        if xfwd:
            xff_ip = _xff_rightmost_client_ip(xfwd)
            if xff_ip:
                ip = xff_ip
        body_ip = _parse_ip(str(body_client_ip or "").strip()) if body_client_ip else None
        if body_ip:
            ip = body_ip
    elif body_client_ip:
        body_ip = _parse_ip(str(body_client_ip).strip())
        trusted = _trusted_proxy_peers()
        peer_ip = _parse_ip(peer_host) or peer_host
        if body_ip and trusted and peer_ip in trusted and (ip == "unknown" or ip == peer_ip):
            ip = body_ip

    return ip if ip != "unknown" else None


def set_http_client(client: httpx.AsyncClient):
    """Inject the shared httpx client from ``main.lifespan``."""
    global http_client
    http_client = client


async def _redis_call(redis_func, *args, **kwargs):
    """Run a Redis coroutine through the circuit breaker; propagate ``CIRCUIT_OPEN`` sentinel."""
    try:
        return await _redis_call_impl(redis_func, *args, **kwargs)
    except (RedisCircuitOpenError, RedisUnavailableError):
        return CIRCUIT_OPEN


def _degraded_classify_response(
    reason: str,
    *,
    fail_open: bool | None = None,
    extra: dict | None = None,
    degraded_header: str | None = None,
) -> JSONResponse:
    """Return allow (fail-open) or block (fail-closed) for dependency degradation.

    F-007: the answer is for this request only. ``cacheable: false`` keeps it out of the Wasm L2
    cache and the classify coalescer (set after ``extra`` so nothing overrides it); ``degraded``
    says why.
    """
    headers: dict[str, str] = {}
    if degraded_header:
        headers["x-swg-degraded"] = degraded_header
    use_fail_open = config.fail_open_on_degraded() if fail_open is None else fail_open
    if use_fail_open:
        content: dict = {"verdict": "allow", "score": 0.0, "reason": reason}
    else:
        content = {"verdict": "block", "score": 1.0, "reason": reason, "fail_closed": True}
    if extra:
        content.update(extra)
    content["cacheable"] = False
    content["degraded"] = True
    return JSONResponse(content=content, status_code=200, headers=headers or None)


async def _degraded_classify_response_for_tenant(
    reason: str,
    tenant_id: str,
    *,
    extra: dict | None = None,
    degraded_header: str | None = None,
) -> JSONResponse:
    """Tenant-aware degraded classify response using per-tenant fail-open config."""
    from .policy.tenant_config import get_tenant_fail_open

    fail_open = await get_tenant_fail_open(tenant_id)
    return _degraded_classify_response(
        reason,
        fail_open=fail_open,
        extra=extra,
        degraded_header=degraded_header,
    )


def _redis_circuit_open_response(*, fail_open: bool | None = None):
    """Degraded response when Redis circuit breaker is open."""
    return _degraded_classify_response("redis_open", fail_open=fail_open, degraded_header="redis_open")

# Activity decision sources (W2-D). Writers set these explicitly; the UI must not infer AI from a score.
DECIDED_BY_VALUES = frozenset(
    {
        "block_list",
        "allow_list",
        "allow_bloom",
        "suffix_allow",
        "override",
        "category",
        "sector_pack",
        "ai",
        "default_allow",
        "default_block",
        "connect_policy",
        "port_refused",
        "degraded",
        "l2_cache",
    }
)

# One edge-intake vocabulary (W2-PF25 / N16): every value the Wasm filter can send
# on ``/audit/edge-decisions``, plus legacy ``l1_*`` / ``bypass_appeal`` aliases,
# mapped to the Activity plan word. Unknown values are rejected at intake.
EDGE_DECIDED_BY_TO_PLAN: dict[str, str] = {
    # Plan words from my-wasm-filter/src/edge_decisions.rs DECIDED_BY_* (identity).
    "block_list": "block_list",
    "allow_list": "allow_list",
    # F-327: allow-bloom hit (may be a false positive); identity plan word.
    "allow_bloom": "allow_bloom",
    "suffix_allow": "suffix_allow",
    "l2_cache": "l2_cache",
    "port_refused": "port_refused",
    "default_allow": "default_allow",
    "default_block": "default_block",
    "degraded": "degraded",
    # Filter DECIDED_BY_SIDECAR; Activity / plainReason have no ``sidecar`` key —
    # keep the historical alias so CONNECT surviving-channel rows stay readable.
    "sidecar": "l2_cache",
    # Legacy aliases (older filter / unit names).
    "l1_block_list": "block_list",
    "l1_allow_list": "allow_list",
    "l1_suffix_allow": "suffix_allow",
    "bypass_appeal": "suffix_allow",
}

_TRAFFIC_DEDUP_SECONDS = 1
_CONNECT_REFUSAL_DEDUP_SECONDS = 60


def edge_decided_by_plan_word(value: str | None) -> str | None:
    """Accept a filter/legacy edge ``decided_by`` and return the Activity plan word, or None."""
    raw = (value or "").strip()
    if not raw:
        return None
    return EDGE_DECIDED_BY_TO_PLAN.get(raw)


def normalize_decided_by(value: str | None) -> str | None:
    raw = (value or "").strip()
    if not raw:
        return None
    if raw in DECIDED_BY_VALUES:
        return raw
    return EDGE_DECIDED_BY_TO_PLAN.get(raw)


def _traffic_dedup_key(
    *,
    tenant_id: str,
    client_ip: str | None,
    host: str,
    verdict: str,
    user_key: str | None = None,
) -> str:
    ip = (client_ip or "").strip() or "-"
    # Include the resolved user (or device) when known so two people behind one
    # address are not merged into one Activity row.
    who = (user_key or "").strip() or "-"
    return get_tenant_key(
        "swg:traffic_dedup",
        f"{ip}:{who}:{(host or '').lower()}:{(verdict or '').lower()}",
        tenant_id=tenant_id,
    )


# Filter-generated Activity correlation id (32 lowercase hex / 128 random bits).
_RECORD_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_ACTIVITY_RECORD_ID_TTL_SECONDS = 10 * 60


def parse_activity_record_id(raw: object) -> str | None:
    """Return a valid filter ``record_id``, or None when absent (older filter).

    Raises:
        ValueError: when present but not exactly 32 lowercase hex characters.
    """
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    if not _RECORD_ID_RE.fullmatch(text):
        raise ValueError("record_id must be 32 lowercase hex characters")
    return text


class ActivityRecordClaim:
    """Result of ``claim_activity_record_id``."""

    __slots__ = ("claimed", "conflict", "existing_verdict", "existing_decided_by")

    def __init__(
        self,
        *,
        claimed: bool,
        conflict: bool = False,
        existing_verdict: str | None = None,
        existing_decided_by: str | None = None,
    ) -> None:
        self.claimed = claimed
        self.conflict = conflict
        self.existing_verdict = existing_verdict
        self.existing_decided_by = existing_decided_by

    def __bool__(self) -> bool:
        return self.claimed


def _record_claim_payload(*, source: str, verdict: str | None, decided_by: str | None) -> str:
    return json.dumps(
        {
            "s": (source or "audit")[:32],
            "v": (verdict or "")[:32],
            "d": (decided_by or "")[:64],
        },
        separators=(",", ":"),
    )


def _parse_record_claim_payload(raw: object) -> tuple[str | None, str | None]:
    if raw is None:
        return None, None
    text = raw.decode() if isinstance(raw, (bytes, bytearray)) else str(raw)
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            return (str(data.get("v") or "") or None, str(data.get("d") or "") or None)
    except Exception:
        pass
    return None, None


async def claim_activity_record_id(
    *,
    tenant_id: str,
    record_id: str,
    source: str,
    verdict: str | None = None,
    decided_by: str | None = None,
    ttl_seconds: int = _ACTIVITY_RECORD_ID_TTL_SECONDS,
) -> ActivityRecordClaim:
    """Atomic Redis ``SET NX`` claim for a filter ``record_id`` (10 minute TTL).

    First writer across workers wins; a later tunnel or edge copy is a duplicate.
    When the stored verdict/decided_by differ from this attempt, ``conflict`` is True
    (filter bug or forged filter token). Redis unavailable → claim succeeds (prefer
    not losing Activity rows; duplicates possible).
    """
    rid = (record_id or "").strip()
    if not rid:
        return ActivityRecordClaim(claimed=True)
    if database.redis_client is None:
        return ActivityRecordClaim(claimed=True)
    key = get_tenant_key(f"swg:activity_record_id:{rid}", tenant_id=tenant_id)
    payload = _record_claim_payload(source=source, verdict=verdict, decided_by=decided_by)
    try:
        created = await database.redis_client.set(
            key, payload, nx=True, ex=max(1, int(ttl_seconds))
        )
        if created:
            return ActivityRecordClaim(claimed=True)
        existing_raw = await database.redis_client.get(key)
        ev, ed = _parse_record_claim_payload(existing_raw)
        conflict = False
        if (verdict or "") and ev and (verdict or "") != ev:
            conflict = True
        if (decided_by or "") and ed and (decided_by or "") != ed:
            conflict = True
        return ActivityRecordClaim(
            claimed=False,
            conflict=conflict,
            existing_verdict=ev,
            existing_decided_by=ed,
        )
    except Exception:
        logger.debug("activity record_id claim failed", exc_info=True)
        return ActivityRecordClaim(claimed=True)


def _writes_activity(func: object) -> bool:
    """A background task that writes an Activity row (it takes the request's ``record_id``)."""
    try:
        return "record_id" in inspect.signature(func).parameters  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return False


async def _write_once_per_request(func, tenant_id: str, record_id: str, args: tuple, kwargs: dict) -> None:
    claim = await claim_activity_record_id(
        tenant_id=tenant_id,
        record_id=record_id,
        source="classify",
        verdict=str(kwargs.get("verdict") or ""),
        decided_by=str(kwargs.get("decided_by") or ""),
    )
    if not claim.claimed:
        # The same request written a second time (inside the classification, then after coalescing).
        logger.debug("activity: second write of request %s dropped", record_id)
        return
    await func(*args, record_id=record_id, **kwargs)


class _OncePerRequestTasks:
    """``BackgroundTasks`` for one classify request (W2-PF8, R26): every Activity write made while answering
    it carries the request's id; the first write claims it, a second write of the same request is dropped,
    and the row skips the time window (``log_request``). Other tasks, and writes that bring their own id,
    their own window (``dedup_ttl_seconds``) or ``skip_dedup``, pass through unchanged."""

    def __init__(self, tasks, *, tenant_id: str, record_id: str) -> None:
        self._tasks = tasks
        self._tenant_id = tenant_id
        self._record_id = record_id
        #: What decided the request, from its first write that says so (W2-PF12: the answer carries it too).
        self.decided_by: str | None = None

    def add_task(self, func, *args, **kwargs) -> None:
        if self.decided_by is None and kwargs.get("decided_by"):
            self.decided_by = str(kwargs["decided_by"])
        if (
            _writes_activity(func)
            and "record_id" not in kwargs
            and kwargs.get("dedup_ttl_seconds") is None
            and not kwargs.get("skip_dedup")
        ):
            self._tasks.add_task(_write_once_per_request, func, self._tenant_id, self._record_id, args, kwargs)
            return
        self._tasks.add_task(func, *args, **kwargs)

    def __getattr__(self, name: str):
        return getattr(self._tasks, name)


def once_per_request_tasks(tasks, *, tenant_id: str, record_id: str | None = None) -> _OncePerRequestTasks:
    """Wrap a request's ``BackgroundTasks`` so its Activity writes become one row; ``record_id``: a new id."""
    import uuid

    rid = record_id or uuid.uuid4().hex
    return _OncePerRequestTasks(tasks, tenant_id=(tenant_id or "global").strip() or "global", record_id=rid)


def edge_row_url(host: str, port: int | None, scheme: object, method: str) -> str:
    """The Activity URL of a filter decision record (W2-PF8, D4): the scheme and host the user asked for,
    the port only when it is not the scheme's own. No path: the filter sends only its hash (W2-B2).
    An older filter sends no scheme: CONNECT and port 443 are https, anything else http."""
    s = str(scheme or "").strip().lower()
    if s not in ("http", "https"):
        s = "https" if (method or "").upper() == "CONNECT" or port == 443 else "http"
    default = 443 if s == "https" else 80
    return f"{s}://{host}" if not port or port == default else f"{s}://{host}:{port}"


def _connect_refusal_dedup_key(*, tenant_id: str, client_ip: str | None, host_port: str, reason: str) -> str:
    ip = (client_ip or "").strip() or "-"
    return get_tenant_key(
        "swg:connect_refusal_dedup",
        f"{ip}:{(host_port or '').lower()}:{(reason or '').strip()}",
        tenant_id=tenant_id,
    )


async def _traffic_dup_guard(
    *,
    tenant_id: str,
    client_ip: str | None,
    host: str,
    verdict: str,
    user_key: str | None = None,
    ttl_seconds: int = _TRAFFIC_DEDUP_SECONDS,
) -> tuple[bool, int]:
    """Return (should_write_row, dup_count). Suppressed repeats increment Redis and skip Mongo."""
    if database.redis_client is None:
        return True, 1
    key = _traffic_dedup_key(
        tenant_id=tenant_id,
        client_ip=client_ip,
        host=host,
        verdict=verdict,
        user_key=user_key,
    )
    try:
        created = await database.redis_client.set(key, "1", nx=True, ex=max(1, int(ttl_seconds)))
        if created:
            return True, 1
        try:
            n = await database.redis_client.incr(key)
        except Exception:
            n = 2
        with contextlib.suppress(Exception):
            await database.redis_client.expire(key, max(1, int(ttl_seconds)))
        return False, int(n)
    except Exception:
        logger.debug("traffic dedup guard failed", exc_info=True)
        return True, 1


async def log_request(
    url: str,
    edge: float | None,
    heavy: float | None,
    final: float | None,
    verdict: str,
    page_text: str | None = None,
    ja3_hash: str | None = None,
    user_id: str = "anonymous",
    client_ip: str | None = None,
    channel: str = "web",
    reason: str | None = None,
    decided_by: str | None = None,
    ai_used: bool | None = None,
    status: int | None = None,
    response_flags: str | None = None,
    skip_dedup: bool = False,
    dedup_ttl_seconds: int | None = None,
    path_hash: str | None = None,
    request_id: str | None = None,
    record_id: str | None = None,
    timestamp: datetime | None = None,
    ts_skewed: bool = False,
    cached_from: str | None = None,
):
    """Insert one classify audit document into Mongo ``requests`` (best-effort).

    Per-(client, user/device, host, verdict) duplicate guard (default 1 s) protects Mongo;
    suppressed repeats increment ``dup_count`` on the key (F-097). Writers must set ``decided_by``.
    Filter ``record_id`` dedup is applied at the tunnel/edge ingest routes (not here).

    W2-PF8 (R26): a write that carries a ``record_id`` is one request, already claimed exactly by that
    id (the edge and tunnel routes, the classify route's ``once_per_request_tasks``): it is its own row and
    skips the time window, which keyed on the host at write time and merged two requests flushed together.
    A writer that sets ``dedup_ttl_seconds`` (CONNECT refusals) keeps its window.
    """
    try:
        from .policy.source_identity import attach_source_fields

        safe_url = sanitize_url_for_logging(url)
        tenant_id = (get_tenant_id() or "global").strip() or "global"
        host = (urlparse(safe_url).hostname or urlparse(url).hostname or "").lower()
        ident = await attach_source_fields(
            tenant_id=tenant_id,
            jwt_sub=user_id,
            client_ip=client_ip,
        )
        row_client_ip = ident.get("client_ip") or client_ip
        # Dedup by the resolved person/device when known so two users on one NAT stay distinct.
        user_key = (ident.get("user_id") or "").strip()
        if not user_key or user_key in {"anonymous", "(no user)", "unattributed"}:
            user_key = (ident.get("device_id") or "").strip() or None
        db = normalize_decided_by(decided_by)
        ai = bool(ai_used) if ai_used is not None else False

        dup_count = 1
        exact = bool(record_id) and dedup_ttl_seconds is None
        if not skip_dedup and not exact:
            should_write, dup_count = await _traffic_dup_guard(
                tenant_id=tenant_id,
                client_ip=row_client_ip,
                host=host or safe_url,
                verdict=str(verdict or ""),
                user_key=user_key,
                ttl_seconds=dedup_ttl_seconds or _TRAFFIC_DEDUP_SECONDS,
            )
            if not should_write:
                await _bump_existing_dup_count(
                    tenant_id=tenant_id,
                    url=safe_url,
                    verdict=str(verdict or ""),
                    client_ip=row_client_ip,
                    user_id=ident.get("user_id"),
                    dup_count=dup_count,
                )
                return

        doc = {
            "url": safe_url,
            "edge_score": edge,
            "heavy_score": heavy,
            "final_score": final,
            "verdict": verdict,
            "ja3_hash": ja3_hash,
            "user_id": ident["user_id"],
            "tenant_id": get_tenant_id(),
            "timestamp": timestamp or datetime.now(timezone.utc),
            "channel": (channel or "web").strip().lower() or "web",
            "ai_used": ai,
            "dup_count": dup_count,
        }
        if db:
            doc["decided_by"] = db
        if reason:
            doc["reason"] = reason
        if status is not None:
            doc["status"] = int(status)
        if response_flags:
            doc["response_flags"] = str(response_flags)[:256]
        if path_hash:
            doc["path_hash"] = str(path_hash)[:64]
        if request_id:
            doc["request_id"] = str(request_id)[:64]
        if record_id:
            doc["record_id"] = str(record_id)[:32]
        if cached_from:
            # W2-PF10: why a verdict the filter answered from its cache was cached (decided_by stays l2_cache).
            doc["cached_from"] = str(cached_from)[:32]
        if ts_skewed:
            doc["ts_skewed"] = True
        if ident.get("client_ip"):
            doc["client_ip"] = ident["client_ip"]
        elif client_ip:
            doc["client_ip"] = client_ip
        if ident.get("source_hostname"):
            doc["source_hostname"] = ident["source_hostname"]
        if ident.get("os_user"):
            doc["os_user"] = ident["os_user"]
        if ident.get("device_id"):
            doc["device_id"] = ident["device_id"]
        if ident.get("classifier_sub"):
            doc["classifier_sub"] = ident["classifier_sub"]
        if page_text and verdict in ["rbi", "block"]:
            redacted_text = redact_text(page_text)
            doc["page_text"] = redacted_text[:5000]
        await _enqueue_mongo_doc(doc)
    except Exception:
        logger.warning("Failed to log request to MongoDB", exc_info=True)


async def _bump_existing_dup_count(
    *,
    tenant_id: str,
    url: str,
    verdict: str,
    client_ip: str | None,
    dup_count: int,
    user_id: str | None = None,
) -> None:
    """Raise ``dup_count`` on the kept Activity row when a duplicate is suppressed."""
    coll = database.mongo_collection
    if coll is None:
        return
    query: dict = {"url": url, "verdict": verdict}
    if tenant_id:
        query["tenant_id"] = tenant_id
    if client_ip:
        query["client_ip"] = client_ip
    if user_id:
        query["user_id"] = user_id
    try:
        if hasattr(coll, "find_one_and_update"):
            await coll.find_one_and_update(query, {"$set": {"dup_count": int(dup_count)}}, sort=[("timestamp", -1)])
        else:
            await coll.update_one(query, {"$set": {"dup_count": int(dup_count)}})
    except Exception:
        logger.debug("dup_count bump failed", exc_info=True)


async def update_wildcard_last_seen(url: str, *, tenant_id: str | None = None):
    """Update ``swg:wildcard_meta`` when an allow hits an active wildcard pattern."""
    try:
        tid = (tenant_id or get_tenant_id() or "global").strip() or "global"
        domain = urlparse(url).netloc.split(":")[0].lower()
        aw_key = get_tenant_key("swg:active_wildcards", tenant_id=tid)
        matched = await find_set_member_matching(
            aw_key,
            predicate=lambda pattern: matches_wildcard(domain, pattern),
        )
        if matched:
            await database.redis_client.hset(
                get_tenant_key("swg:wildcard_meta", tenant_id=tid),
                matched,
                datetime.now(timezone.utc).isoformat(),
            )
    except Exception:
        logger.warning(
            "Failed to update wildcard last seen for %s",
            sanitize_url_for_logging(url),
            exc_info=True,
        )


async def log_and_update_wildcard(
    *,
    url: str,
    edge: float | None,
    heavy: float | None = None,
    final: float | None,
    verdict: str,
    page_text: str | None = None,
    ja3_hash: str | None = None,
    user_id: str = "anonymous",
    client_ip: str | None = None,
    channel: str = "web",
    reason: str | None = None,
    decided_by: str | None = None,
    ai_used: bool | None = None,
    status: int | None = None,
    response_flags: str | None = None,
    skip_dedup: bool = False,
    dedup_ttl_seconds: int | None = None,
    path_hash: str | None = None,
    request_id: str | None = None,
    record_id: str | None = None,
    timestamp: datetime | None = None,
    ts_skewed: bool = False,
    cached_from: str | None = None,
):
    """Background task: log classify row and refresh wildcard last-seen on allow."""
    await log_request(
        url,
        edge,
        heavy,
        final,
        verdict,
        page_text=page_text,
        ja3_hash=ja3_hash,
        user_id=user_id,
        client_ip=client_ip,
        channel=channel,
        reason=reason,
        decided_by=decided_by,
        ai_used=ai_used,
        status=status,
        response_flags=response_flags,
        skip_dedup=skip_dedup,
        dedup_ttl_seconds=dedup_ttl_seconds,
        path_hash=path_hash,
        request_id=request_id,
        record_id=record_id,
        timestamp=timestamp,
        ts_skewed=ts_skewed,
        cached_from=cached_from,
    )
    if verdict == "allow":
        await update_wildcard_last_seen(url, tenant_id=get_tenant_id())


async def enqueue_offline_heavy_task(*, url: str, user_id: str, ja3_hash: str, edge_score: float):
    """Push a grey-zone URL to the offline heavy Redis stream (best-effort)."""
    if not config.OFFLINE_HEAVY_ENABLED:
        return
    try:
        await database.redis_client.xadd(
            config.OFFLINE_HEAVY_STREAM_NAME,
            {
                "url": url,
                "user_id": user_id or "anonymous",
                "tenant_id": get_tenant_id(),
                "ja3_hash": ja3_hash or "",
                "edge_score": str(edge_score),
                "queued_at": datetime.now(timezone.utc).isoformat(),
            },
            maxlen=config.OFFLINE_HEAVY_STREAM_MAXLEN,
            approximate=True,
        )
    except Exception:
        logger.warning(
            "Failed to enqueue offline heavy task for %s",
            sanitize_url_for_logging(url),
            exc_info=True,
        )


# ---------- Goblin RBI (deprecated import aliases) ----------
from .rbi import engine as _rbi_engine


def _rbi_public_origin() -> str:
    """Deprecated: no browser fallback origin for Goblin hop."""
    return ""


async def create_rbi_session_detailed(
    url: str | None = None,
    *,
    image_id: str | None = None,
    tenant: str = "global",
    user: str = "policy",
    client_ip: str | None = None,
    ttl_minutes: int | None = None,
) -> dict | None:
    """Deprecated: use ``rbi_service.create_or_reuse_saas_rbi_session``."""
    from . import rbi_service

    handoff = await rbi_service.create_or_reuse_saas_rbi_session(
        url=url or "",
        user_id=user,
        tenant_id=tenant,
        client_ip=client_ip,
    )
    if handoff.get("status") == "capacity_full":
        return {
            "denied": True,
            "reason": handoff.get("reason") or "max_sessions",
            "engine": "goblin",
        }
    if handoff.get("status") not in ("ok", "reuse"):
        return None
    sid = handoff.get("rbi_session_id") or handoff.get("kasm_id")
    return {
        "kasm_id": sid,
        "rbi_session_id": sid,
        "connect_url": handoff.get("connect_url"),
        "reused": handoff.get("reused", False),
        "engine": "goblin",
        "image_id": image_id or "firefox",
    }


async def create_rbi_session(url: str) -> str | None:
    """Deprecated: use ``rbi_service`` tracked handoff helpers."""
    detailed = await create_rbi_session_detailed(url)
    if not detailed or detailed.get("denied"):
        return None
    return detailed.get("connect_url")


async def destroy_rbi_session(session_id: str, user_id: str | None = None) -> bool:
    kid = (session_id or "").strip()
    if not kid:
        return False
    return await _rbi_engine.destroy(kid)


async def list_rbi_images() -> list[dict]:
    return await _rbi_engine.list_images()


async def is_rbi_available() -> bool:
    return await _rbi_engine.available()
