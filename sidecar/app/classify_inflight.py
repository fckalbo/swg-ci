"""Coalesce concurrent /classify requests across workers (local + Redis).

The key is per host on purpose (the verdict is per host); what waiters receive is the verdict,
never another request's payload (W2-C):

- F-007, F-011: a failure is not shared; each waiter runs its own classification, once. A
  degraded answer reaches only the requests already waiting on the same in-flight classification
  in this worker (it is ``cacheable: false``, never published and never kept).
- F-010: RBI launches, warnings and answers marked ``cacheable``/``shareable`` false are not
  shared. A block is shared without the leader's block page: a waiter that passes a
  ``ClassifyRequester`` gets its own page, one that does not runs its own classification.
- F-011: a published result expires ``CLASSIFY_COALESCE_RESULT_TTL_SECONDS`` after it was
  written; reading it never extends it.
- Review P2-1: a published result carries the tenant's ``swg:policy_generation`` read before the
  leader classified; a result from another generation (or with no readable generation) is a miss.
- Review P3-4: the ``/classify/fast`` allow for a site the policy does not know is never shared.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, TypeVar
from urllib.parse import urlparse

from . import config, database
from .auth import Identity, get_tenant_id, get_tenant_key

try:
    from ..circuit_breaker import CIRCUIT_OPEN, circuit_breaker
except ImportError:
    from circuit_breaker import CIRCUIT_OPEN, circuit_breaker

logger = logging.getLogger(__name__)

T = TypeVar("T")

_lock = asyncio.Lock()
_inflight: dict[str, "_InflightEntry"] = {}

_RESULT_PREFIX = "swg:classify:result:"
_INFLIGHT_PREFIX = "swg:classify:inflight:"
# v2 (W2-C): published payloads carry no per-request field. Readers ignore v1 payloads, which can
# hold one user's block page, while sidecars of both versions share Redis during an upgrade.
_PAYLOAD_VERSION = 2
# A waiter cannot use the shared result as its own answer: it runs its own classification.
_RUN_OWN = object()


@dataclass
class _InflightEntry:
    event: asyncio.Event = field(default_factory=asyncio.Event)
    result: Any = None
    shared: dict[str, Any] | None = None


@dataclass(frozen=True)
class ClassifyRequester:
    """The request a waiter answers: its block page is built from these, never from the leader's (F-010)."""

    url: str
    identity: Identity
    jwt_raw: str | None = None


def classify_dedup_key(
    *,
    tenant_id: str,
    url: str,
    method: str,
    channel: str = "",
    ja3_hash: str = "",
    fast: bool = False,
) -> str:
    """Stable key for in-flight coalescing (tenant + host + method + channel + ja3 prefix).

    ``fast`` (``/classify/fast``, which skips the AI) gives the route its own key (review P3-4).
    """
    host = (urlparse(url).hostname or url).lower().strip(".")
    meth = (method or "GET").upper()
    tenant = (tenant_id or "global").strip() or "global"
    ch = (channel or "default").strip() or "default"
    if fast:
        ch = f"{ch}:fast"
    ja3 = (ja3_hash or "").strip().lower()[:16]
    if ja3:
        return f"{tenant}:{host}:{meth}:{ch}:{ja3}"
    return f"{tenant}:{host}:{meth}:{ch}"


def _redis_result_key(dedup_key: str) -> str:
    return f"{_RESULT_PREFIX}{dedup_key}"


def _redis_inflight_key(dedup_key: str) -> str:
    return f"{_INFLIGHT_PREFIX}{dedup_key}"


def classify_result_json(result: Any) -> str:
    """Single JSON serialization for Redis coalesce payloads (FA-073)."""
    return json.dumps(encode_classify_result(result), separators=(",", ":"), default=str)


def encode_classify_result(result: Any) -> dict[str, Any]:
    """Serialize a classify handler result for Redis waiters."""
    from fastapi import HTTPException
    from fastapi.responses import JSONResponse

    if isinstance(result, HTTPException):
        detail = result.detail
        if not isinstance(detail, (str, dict, list)):
            detail = str(detail)
        return {
            "v": _PAYLOAD_VERSION,
            "error": True,
            "status": int(result.status_code),
            "detail": detail,
        }
    # FA-020: a raw exception on the coalesce leader (Triton timeout, pipeline error,
    # etc.) must be propagated to Redis waiters as an ERROR — never silently encoded
    # as an "allow" verdict, which would fail OPEN against FAIL_OPEN=false.
    if isinstance(result, BaseException):
        return {
            "v": _PAYLOAD_VERSION,
            "error": True,
            "status": 503,
            "detail": {
                "code": "COALESCE_LEADER_ERROR",
                "message": f"{type(result).__name__}: {str(result)[:200]}",
            },
        }
    hit_type = ""
    body: Any
    status = 200
    if isinstance(result, JSONResponse):
        hit_type = str(result.headers.get("X-Policy-Hit-Type") or "")
        status = int(result.status_code)
        body = json.loads(bytes(result.body).decode("utf-8"))
    elif isinstance(result, dict):
        body = result
    elif hasattr(result, "model_dump"):
        body = result.model_dump()
    else:
        from starlette.responses import Response as StarletteResponse

        if isinstance(result, StarletteResponse):
            hit_type = str(result.headers.get("X-Policy-Hit-Type") or "")
            status = int(result.status_code)
            raw = bytes(result.body or b"")
            body = json.loads(raw.decode("utf-8")) if raw else {}
            return {
                "v": _PAYLOAD_VERSION,
                "error": False,
                "hit_type": hit_type,
                "body": body,
                "status": status,
            }
        # Unknown/opaque result type: fail CLOSED rather than fabricating an allow.
        return {
            "v": _PAYLOAD_VERSION,
            "error": True,
            "status": 503,
            "detail": {
                "code": "COALESCE_OPAQUE_RESULT",
                "message": f"unexpected classify result type: {type(result).__name__}",
            },
        }
    return {"v": _PAYLOAD_VERSION, "error": False, "hit_type": hit_type, "body": body, "status": status}


def materialize_classify_result(payload: dict[str, Any], materialize: Callable[[dict[str, Any]], T]) -> T:
    """Rebuild handler result from a cached Redis payload."""
    if payload.get("error"):
        from fastapi import HTTPException

        raise HTTPException(status_code=int(payload.get("status") or 500), detail=payload.get("detail"))
    return materialize(
        {
            "body": payload.get("body") or {},
            "hit_type": str(payload.get("hit_type") or ""),
            "status": int(payload.get("status") or 200),
        }
    )


def _per_request(body: dict[str, Any]) -> bool:
    """True for an answer that belongs to one request: RBI launch, warning, or marked so."""
    if body.get("shareable") is False or str(body.get("verdict") or "").strip().lower() in ("rbi", "warn"):
        return True
    return bool(body.get("redirect_url")) or any(str(k).startswith("rbi_") for k in body)


def _shareable(body: dict[str, Any]) -> bool:
    """False for an answer that is per request, degraded, ``cacheable: false``, or from ``/classify/fast``."""
    if body.get("cacheable") is False or body.get("degraded") or _per_request(body):
        return False
    return body.get("reason") != "fast_path_policy_unknown"


def _in_flight_only(body: dict[str, Any]) -> bool:
    """A degraded allow or block with nothing per request (review P3-1).

    The requests already waiting on this in-flight classification take it, so a hung dependency
    costs one attempt per worker, not one per request. It says ``cacheable: false``, is never
    published, and is gone when the batch ends (F-007, F-011).
    """
    if not body.get("degraded") or "block_html" in body or _per_request(body):
        return False
    return str(body.get("verdict") or "").strip().lower() in ("allow", "block")


def shared_classify_payload(result: Any) -> dict[str, Any] | None:
    """The part of a leader's result that waiters and other sidecars may reuse, or ``None``.

    ``None`` (each waiter runs its own classification) for a failure (F-011) or a per-request
    answer (F-010). A degraded answer with nothing per request is marked ``in_flight_only``: local
    waiters of the same batch take it, Redis never sees it (F-007). A block keeps its verdict and
    reason but not the leader's page (appeal token bound to the leader's user and URL, the leader's
    language) nor its reference (W2-PF4); ``block_page`` tells the reader to build its own.
    """
    payload = encode_classify_result(result)
    body = payload.get("body")
    if payload.get("error") or not isinstance(body, dict):
        return None
    if _in_flight_only(body):
        return {**payload, "in_flight_only": True}
    if not _shareable(body):
        return None
    if "block_html" in body:
        if str(body.get("verdict") or "").strip().lower() != "block":
            return None
        body = {k: v for k, v in body.items() if k not in ("block_html", "request_id")}
        payload = {**payload, "body": body, "block_page": True}
    return payload


def _materialize_shared(
    payload: dict[str, Any],
    materialize: Callable[[dict[str, Any]], T],
    requester: ClassifyRequester | None,
) -> Any:
    """This request's result from a shared payload, or ``_RUN_OWN`` when it needs a page it cannot build."""
    if not payload.get("block_page"):
        return materialize_classify_result(payload, materialize)
    if requester is None:
        return _RUN_OWN
    from .block_page import _block_payload

    body = _block_payload(
        dict(payload.get("body") or {}),
        url=requester.url,
        identity=requester.identity,
        jwt_raw=requester.jwt_raw,
    )
    return materialize_classify_result({**payload, "body": body}, materialize)


def _parse_cached_payload(raw: Any) -> dict[str, Any] | None:
    if not raw:
        return None
    try:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        payload = json.loads(str(raw))
    except Exception:
        return None
    if not isinstance(payload, dict) or payload.get("v") != _PAYLOAD_VERSION:
        return None
    return payload


def _generation_key(tenant_id: str) -> str:
    """The counter admin list and override changes bump (``policy/cache_invalidation.py``)."""
    return get_tenant_key("swg:policy_generation", tenant_id=(tenant_id or "global").strip() or "global")


def _parse_generation(raw: Any) -> int | None:
    """Policy generation (0 when never bumped), or ``None`` when the value cannot be read."""
    if raw is None:
        return 0
    try:
        return int(raw.decode() if isinstance(raw, (bytes, bytearray)) else str(raw))
    except (TypeError, ValueError, UnicodeDecodeError):
        return None


async def _redis_fetch_result(key: str, tenant_id: str) -> tuple[dict[str, Any] | None, int | None]:
    """``(result, generation)``: the published result for ``key`` if it was decided under the tenant's
    current policy generation (review P2-1), and that generation (``None`` when it cannot be read).

    One ``MGET`` reads both. Reading never extends the result (F-011): it expires TTL s after its write.
    """
    if database.redis_client is None:
        return None, None
    try:
        raw = await circuit_breaker.call(
            database.redis_client.mget, [_redis_result_key(key), _generation_key(tenant_id)]
        )
    except Exception as exc:
        logger.debug("classify coalesce read failed key=%s: %s", key, exc)
        return None, None
    if raw is CIRCUIT_OPEN or not isinstance(raw, (list, tuple)) or len(raw) != 2:
        return None, None
    generation = _parse_generation(raw[1])
    payload = _parse_cached_payload(raw[0])
    if payload is None or generation is None or payload.get("gen") != generation:
        return None, generation
    return payload, generation


async def _redis_inflight_held(key: str) -> bool:
    """True while some sidecar's leader holds the in-flight lock for ``key``."""
    if database.redis_client is None:
        return False
    try:
        held = await circuit_breaker.call(database.redis_client.exists, _redis_inflight_key(key))
    except Exception as exc:
        logger.debug("classify coalesce lock check failed key=%s: %s", key, exc)
        return False
    return held is not CIRCUIT_OPEN and bool(held)


async def _redis_set_nx_inflight(key: str) -> bool:
    if database.redis_client is None:
        return True
    ttl = max(1, int(config.CLASSIFY_COALESCE_LOCK_TTL_SECONDS))
    try:
        ok = await circuit_breaker.call(
            database.redis_client.set,
            _redis_inflight_key(key),
            "1",
            nx=True,
            ex=ttl,
        )
        if ok is CIRCUIT_OPEN:
            return False
        return bool(ok)
    except Exception as exc:
        logger.warning("classify coalesce SET NX failed key=%s: %s", key, exc)
        return False


async def _redis_publish_result(key: str, shared: dict[str, Any], generation: int) -> None:
    """Publish a ``shared_classify_payload`` stamped with the policy ``generation`` it was decided
    under; it expires TTL s after this write."""
    if database.redis_client is None:
        return
    ttl = max(1, int(config.CLASSIFY_COALESCE_RESULT_TTL_SECONDS))
    payload = json.dumps({**shared, "gen": generation}, separators=(",", ":"), default=str)
    try:
        await circuit_breaker.call(
            database.redis_client.set,
            _redis_result_key(key),
            payload,
            ex=ttl,
        )
    except Exception as exc:
        logger.debug("classify coalesce result publish failed key=%s: %s", key, exc)


async def _redis_clear_inflight(key: str) -> None:
    if database.redis_client is None:
        return
    try:
        await circuit_breaker.call(database.redis_client.delete, _redis_inflight_key(key))
    except Exception:
        pass


async def _redis_poll_result(key: str, tenant_id: str) -> dict[str, Any] | None:
    if database.redis_client is None:
        return None
    deadline = time.monotonic() + float(config.CLASSIFY_COALESCE_WAIT_TIMEOUT_SECONDS)
    interval = max(0.01, float(config.CLASSIFY_COALESCE_POLL_INTERVAL_SECONDS))
    while time.monotonic() < deadline:
        payload, _ = await _redis_fetch_result(key, tenant_id)
        if payload is not None:
            return payload
        if not await _redis_inflight_held(key):
            # F-011: the leader released its lock without publishing (it failed, or its answer was
            # for its own request): stop waiting. One more read covers a publish that raced the check.
            return (await _redis_fetch_result(key, tenant_id))[0]
        await asyncio.sleep(interval)
    return None


async def _renew_inflight_lock(key: str, stop: asyncio.Event) -> None:
    """Extend the inflight lock while the Redis leader runs inference."""
    if database.redis_client is None:
        return
    ttl = max(1, int(config.CLASSIFY_COALESCE_LOCK_TTL_SECONDS))
    interval = max(0.5, ttl / 2.0)
    inflight_key = _redis_inflight_key(key)
    while not stop.is_set():
        try:
            await asyncio.wait_for(stop.wait(), timeout=interval)
            break
        except asyncio.TimeoutError:
            pass
        if stop.is_set():
            break
        try:
            await circuit_breaker.call(database.redis_client.expire, inflight_key, ttl)
        except Exception:
            pass


def _inc_coalesce_metric(scope: str) -> None:
    try:
        from .classifier_metrics import swg_classify_coalesced_waiters_total

        swg_classify_coalesced_waiters_total.labels(scope=scope).inc()
    except Exception:
        pass


async def coalesce_classify(
    key: str,
    fn: Callable[[], Awaitable[T]],
    *,
    materialize: Callable[[dict[str, Any]], T] | None = None,
    requester: ClassifyRequester | None = None,
    tenant_id: str | None = None,
) -> T:
    """Run ``fn`` once per ``key``; concurrent local + Redis waiters share the verdict.

    A waiter reuses the leader's result only when it is requester-independent
    (``shared_classify_payload``); a shared block gets the waiter's own page from ``requester``.
    Otherwise, or when the leader failed, the waiter runs ``fn`` itself, once.

    ``tenant_id`` selects the policy generation that stamps and checks Redis results; it defaults to
    the request's tenant context (``auth.get_tenant_id``, set by ``get_current_identity``).
    """
    async with _lock:
        entry = _inflight.get(key)
        if entry is None:
            entry = _InflightEntry()
            _inflight[key] = entry
            local_leader = True
        else:
            local_leader = False

    if not local_leader:
        _inc_coalesce_metric("local")
        await entry.event.wait()
        result: Any = _RUN_OWN
        if entry.shared is not None:
            if not entry.shared.get("block_page"):
                result = entry.result  # nothing in it belongs to the leader's request
            elif materialize is not None:
                result = _materialize_shared(entry.shared, materialize, requester)
        if result is not _RUN_OWN:
            return result
        _inc_coalesce_metric("own")
        return await fn()

    redis_leader = False
    renew_stop: asyncio.Event | None = None
    renew_task: asyncio.Task[None] | None = None
    use_redis = bool(config.CLASSIFY_REDIS_COALESCE)
    tenant = (tenant_id or get_tenant_id() or "global").strip() or "global"
    generation: int | None = None  # read before fn runs: a change during the run makes the stamp stale
    try:
        if use_redis:
            cached, generation = await _redis_fetch_result(key, tenant)
            if cached is not None:
                if materialize is None:
                    raise RuntimeError("coalesce materialize callback required for Redis cache hits")
                result = _materialize_shared(cached, materialize, requester)
                if result is not _RUN_OWN:
                    _inc_coalesce_metric("cache")
                    entry.result, entry.shared = result, cached
                    return result

            redis_leader = await _redis_set_nx_inflight(key)
            if not redis_leader:
                _inc_coalesce_metric("redis")
                cached = await _redis_poll_result(key, tenant)
                if cached is not None:
                    if materialize is None:
                        raise RuntimeError("coalesce materialize callback required for Redis waiters")
                    result = _materialize_shared(cached, materialize, requester)
                    if result is not _RUN_OWN:
                        entry.result, entry.shared = result, cached
                        return result
                _inc_coalesce_metric("fallback")
                logger.debug("classify coalesce: no usable shared result key=%s — direct run", key)
            else:
                renew_stop = asyncio.Event()
                renew_task = asyncio.create_task(_renew_inflight_lock(key, renew_stop))

        result = await fn()
        # F-011: only a result is ever shared; a failure propagates to this request alone.
        shared = shared_classify_payload(result)
        publish = shared is not None and not shared.get("in_flight_only") and generation is not None
        if use_redis and redis_leader and publish:
            await _redis_publish_result(key, shared, generation)
        entry.result, entry.shared = result, shared
        return result
    finally:
        if renew_stop is not None:
            renew_stop.set()
        if renew_task is not None:
            renew_task.cancel()
            try:
                await renew_task
            except asyncio.CancelledError:
                pass
        if use_redis and redis_leader:
            await _redis_clear_inflight(key)
        entry.event.set()
        async with _lock:
            _inflight.pop(key, None)


async def coalesce_classify_simple(key: str, fn: Callable[[], Awaitable[T]]) -> T:
    """Back-compat wrapper when no Redis materialize step is needed."""
    return await coalesce_classify(key, fn, materialize=None)
