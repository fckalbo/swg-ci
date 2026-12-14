"""Backward-compatible facade for policy gates (implementation in ``policy/``)."""

from __future__ import annotations

from fastapi import BackgroundTasks

from .auth import Identity
from .models import ClassifyRequest
from .classifier_io import _ClassifyPhaseTimer
from .policy import PolicyService
from .policy.models import PolicyDecision, PolicyOutcome
from .policy.repository import (
    get_override,
    is_blocklisted,
    is_threat_feed_blocklisted,
    is_whitelisted,
)

__all__ = [
    "PolicyDecision",
    "PolicyOutcome",
    "PolicyService",
    "get_override",
    "is_blocklisted",
    "is_threat_feed_blocklisted",
    "is_whitelisted",
    "_classify_preamble_gates",
    "_classify_redis_cache_lookup",
    "_classify_redis_cache_write",
]


async def _classify_preamble_gates(
    *,
    url: str,
    safe_url: str,
    method: str,
    ja3_hash: str,
    user_id: str,
    peer_ip: str | None,
    identity: Identity,
    classify_request: ClassifyRequest,
    background_tasks: BackgroundTasks,
    _timing: _ClassifyPhaseTimer | None,
) -> dict | None:
    """Policy gates before ML/cache scoring. Returns a verdict dict or None to continue."""
    decision = await PolicyService.evaluate_preamble(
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
    if decision.outcome == PolicyOutcome.UNKNOWN:
        return None
    return decision.response


async def _classify_redis_cache_lookup(
    *,
    url: str,
    safe_url: str,
    method: str,
    identity: Identity,
    classify_request: ClassifyRequest,
    background_tasks: BackgroundTasks,
    user_id: str,
    peer_ip: str | None,
    ja3_hash: str,
    _timing: _ClassifyPhaseTimer | None,
) -> dict | None:
    """Return a verdict dict when Redis threat-feed cache hits; None to continue scoring."""
    decision = await PolicyService.evaluate_cache(
        url=url,
        safe_url=safe_url,
        method=method,
        identity=identity,
        classify_request=classify_request,
        background_tasks=background_tasks,
        user_id=user_id,
        peer_ip=peer_ip,
        ja3_hash=ja3_hash,
        _timing=_timing,
    )
    if decision.outcome == PolicyOutcome.UNKNOWN:
        return None
    return decision.response


async def _classify_redis_cache_write(
    *,
    url: str,
    safe_url: str,
    final_score: float,
    tenant_id: str,
    _timing: _ClassifyPhaseTimer | None,
) -> None:
    """Persist final score to Redis threat-feed cache (best-effort)."""
    await PolicyService.write_cache(
        url=url,
        safe_url=safe_url,
        final_score=final_score,
        tenant_id=tenant_id,
        _timing=_timing,
    )
