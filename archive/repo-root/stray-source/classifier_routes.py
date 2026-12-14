"""FastAPI router and /classify handler."""

import json
import logging
import time
from typing import Any

import pydantic
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse, Response
from opentelemetry.propagate import extract

from .auth import Identity, get_current_identity, get_tenant_key
from . import config, database, tracing
from .appliance_setup import enforce_appliance_configured
from .models import ClassifyRequest, ClassifyResponse
from .classifier_io import (
    _ClassifyPhaseTimer,
    _client_ip_from_request,
    sanitize_url_for_logging,
)
from .classification.service import ClassifyService
from .licensing.guard import enforce_classify_license
from .policy.models import PolicyOutcome
from .policy.service import PolicyService
from .classifier_metrics import swg_wasm_shadow_mismatch_total, record_classify_channel
from .classify_inflight import classify_dedup_key, coalesce_classify

logger = logging.getLogger(__name__)

router = APIRouter()

_CLASSIFY_RATE_PREFIX = "classify_rl:"
_ENVOY_WASM_SERVICE_SUB = "envoy-wasm"


def _classify_json(body: Any, hit_type: str = "") -> Any:
    """Return classify JSON with optional ``X-Policy-Hit-Type`` for Wasm shadow compare."""
    headers: dict[str, str] = {}
    if hit_type:
        headers["X-Policy-Hit-Type"] = hit_type
    if isinstance(body, JSONResponse):
        if not headers:
            return body
        merged = dict(body.headers)
        merged.update(headers)
        return Response(
            content=body.body,
            status_code=body.status_code,
            headers=merged,
            media_type=body.media_type or "application/json",
        )
    if headers:
        return JSONResponse(content=body, headers=headers)
    return body


async def _enforce_classify_rate_limit(*, tenant_id: str, user_id: str) -> None:
    """Per-tenant/user Redis rate limit for POST /classify (DoS hardening)."""
    if user_id == _ENVOY_WASM_SERVICE_SUB:
        return
    limit = config.CLASSIFY_RATE_LIMIT_RPS
    if limit <= 0 or database.redis_client is None:
        return
    key = get_tenant_key(f"{_CLASSIFY_RATE_PREFIX}{user_id or 'anonymous'}", tenant_id=tenant_id)
    try:
        from .redis_rate_limit import redis_rate_limit_count

        count = await redis_rate_limit_count(key, 1)
        if count > limit:
            raise HTTPException(status_code=429, detail="Classify rate limit exceeded")
    except HTTPException:
        raise
    except Exception:
        logger.warning("Classify rate-limit Redis error", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate limiting temporarily unavailable",
        )


def _sidecar_verdict_label(body: Any) -> str:
    if isinstance(body, JSONResponse):
        try:
            payload = json.loads(bytes(body.body).decode())
        except Exception:
            return "unknown"
    elif isinstance(body, dict):
        payload = body
    else:
        return "unknown"
    verdict = str(payload.get("verdict") or "").strip().lower()
    if verdict in {"block", "allow", "rbi"}:
        return "block" if verdict == "block" else "allow"
    return "unknown"


def _record_wasm_shadow_compare(request: Request, body: Any) -> None:
    if request.headers.get("x-wasm-shadow-compare", "").strip().lower() not in {"1", "true", "yes"}:
        return
    local = request.headers.get("x-wasm-local-verdict", "").strip().lower()
    if local not in {"allow", "block"}:
        return
    sidecar = _sidecar_verdict_label(body)
    if sidecar == "unknown":
        return
    if local != sidecar:
        swg_wasm_shadow_mismatch_total.labels(local_verdict=local, sidecar_verdict=sidecar).inc()


def _classify_response(request: Request, body: Any, hit_type: str = "") -> Any:
    _record_wasm_shadow_compare(request, body)
    return _classify_json(body, hit_type)


async def _execute_classify(
    *,
    request: Request,
    background_tasks: BackgroundTasks,
    identity: Identity,
    classify_request: ClassifyRequest,
    skip_ml: bool,
    route: str,
) -> Any:
    """Shared classify handler: policy + cache, then ML or fast allow."""
    await enforce_appliance_configured()
    start = time.time()
    _timing = _ClassifyPhaseTimer() if config.LOG_CLASSIFY_TIMING else None
    peer_ip = _client_ip_from_request(request)
    tracer = tracing.get_tracer()
    if tracer:
        try:
            parent_context = extract(dict(request.headers))
            with tracer.start_as_current_span("classify_request_context", context=parent_context) as span:
                span.set_attribute("http.route", route)
        except Exception:
            pass

    url = classify_request.url
    safe_url = sanitize_url_for_logging(url)
    ja3_hash = classify_request.ja3_hash
    method = classify_request.method
    channel = classify_request.channel
    user_id = identity.user_id or "anonymous"
    tenant_id = identity.tenant_id or "global"
    dedup_key = classify_dedup_key(tenant_id=tenant_id, url=url, method=method, channel=channel)

    async def _run() -> Any:
        await _enforce_classify_rate_limit(tenant_id=tenant_id, user_id=user_id)
        await enforce_classify_license(channel=channel)
        logger.info("[Request] Method: %s | URL: %s | JA3: %s", method, safe_url, ja3_hash)

        policy_decision = await PolicyService.decide(
            url=url,
            safe_url=safe_url,
            method=method,
            ja3_hash=ja3_hash,
            user_id=user_id,
            peer_ip=peer_ip,
            identity=identity,
            classify_request=classify_request,
            background_tasks=background_tasks,
            _timing=_timing,
        )
        if policy_decision.outcome != PolicyOutcome.UNKNOWN:
            record_classify_channel(channel=channel, path="policy_hit")
            body = policy_decision.response
            if isinstance(body, dict):
                body = {**body, "channel": channel}
            return _classify_response(request, body, policy_decision.hit_type)

        if skip_ml:
            record_classify_channel(channel=channel, path="fast_path")
            body = {
                "verdict": "allow",
                "score": 0.1,
                "reason": "fast_path_policy_unknown",
                "channel": channel,
            }
            return _classify_response(request, body, "fast_allow")

        ml_response = await ClassifyService.run_ml_scoring(
            url=url,
            safe_url=safe_url,
            method=method,
            ja3_hash=ja3_hash,
            user_id=user_id,
            peer_ip=peer_ip,
            identity=identity,
            classify_request=classify_request,
            background_tasks=background_tasks,
            _timing=_timing,
            start=start,
        )
        record_classify_channel(channel=channel, path="ml_path")
        if isinstance(ml_response, dict):
            ml_response = {**ml_response, "channel": channel}
        return _classify_response(request, ml_response, "ml_path")

    return await coalesce_classify(dedup_key, _run)


async def _parse_classify_request(request: Request) -> ClassifyRequest:
    peer_ip = _client_ip_from_request(request)
    try:
        data = await request.json()
        return ClassifyRequest(**data)
    except (json.JSONDecodeError, pydantic.ValidationError):
        logger.warning(
            "Malformed classification payload received from IP: %s",
            peer_ip,
            exc_info=True,
        )
        raise HTTPException(status_code=400, detail="Invalid JSON payload or missing fields")
    except Exception:
        logger.error("Unexpected error reading request payload", exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.post("/classify", response_model=ClassifyResponse)
async def classify(
    request: Request,
    background_tasks: BackgroundTasks,
    identity: Identity = Depends(get_current_identity),
):
    """Classify a URL for the Envoy Wasm filter: policy gates, ML triage, cache, verdict, optional RBI.

    Side effects:
        May schedule Mongo logging, Redis cache writes, offline-heavy enqueue, and Prometheus metrics.

    Raises:
        HTTPException: 400/500 for malformed payload; 403 when Kasm RBI is unavailable.
    """
    classify_request = await _parse_classify_request(request)
    return await _execute_classify(
        request=request,
        background_tasks=background_tasks,
        identity=identity,
        classify_request=classify_request,
        skip_ml=False,
        route="/classify",
    )


@router.post("/classify/fast", response_model=ClassifyResponse)
async def classify_fast(
    request: Request,
    background_tasks: BackgroundTasks,
    identity: Identity = Depends(get_current_identity),
):
    """Policy + Redis cache only; skip Triton/ML (Envoy metadata hot path)."""
    classify_request = await _parse_classify_request(request)
    return await _execute_classify(
        request=request,
        background_tasks=background_tasks,
        identity=identity,
        classify_request=classify_request,
        skip_ml=True,
        route="/classify/fast",
    )


@router.get("/classify/test-canary")
async def classify_test_canary(
    identity: Identity = Depends(get_current_identity),
):
    """Deterministic internal check for first-run wizard (Envoy→sidecar path)."""
    _ = identity
    return {
        "status": "ok",
        "verdict": "allow",
        "score": 0.0,
        "reason": "internal_canary",
        "channel": "web",
    }
