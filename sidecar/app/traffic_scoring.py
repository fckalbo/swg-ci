"""Edge scoring for HTTPS CONNECT tunnel audit rows."""

from __future__ import annotations

import logging

try:
    from ..circuit_breaker import CIRCUIT_OPEN
except ImportError:
    from circuit_breaker import CIRCUIT_OPEN

from .auth import get_tenant_id, get_tenant_key
from . import database
from .classifier_io import log_and_update_wildcard, sanitize_url_for_logging
from .policy.cache_invalidation import get_policy_generation, parse_cached_score
from .traffic_host import destination_host_from_url

logger = logging.getLogger(__name__)


async def connect_policy_bypass_reason(url: str, tenant_id: str) -> str | None:
    """Return policy reason when CONNECT should skip ML scoring (whitelist / suffix allow)."""
    score_url = connect_url_for_scoring(url)
    try:
        from .classifier_utils import extract_hostname, wildcard_parent_domains
        from .edge_policy import suffix_table
        from .edge_policy.suffix_compiler import CDN_CLASS_TENANT
        from .policy.repository import is_whitelisted, tenant_suffix_allow_state

        host = extract_hostname(score_url)
        if not host:
            return None
        candidates = [host, *wildcard_parent_domains(host)]
        for candidate in candidates:
            check_url = f"https://{candidate}/"
            wl = await is_whitelisted(check_url, tenant_id=tenant_id)
            if wl is True:
                return "whitelist"
        match = suffix_table.lookup_allow_match(host)
        if match is None:
            return None
        if match.cdn_class == CDN_CLASS_TENANT:
            # W11 s07a round 2: as the classify suffix branch, a tenant base only while its wildcard is active.
            active, _timed = await tenant_suffix_allow_state(host, match.suffix, tenant_id=tenant_id)
            if not active:
                return None
        return "suffix_allow"
    except Exception:
        logger.debug("CONNECT policy bypass check failed for %s", sanitize_url_for_logging(url), exc_info=True)
    return None


def connect_url_for_scoring(url: str) -> str:
    """Canonical URL for cache lookup and edge model (CONNECT logs use :443)."""
    host = destination_host_from_url(url)
    return f"https://{host}/" if host else url


async def lookup_cached_final_score(url: str, tenant_id: str) -> float | None:
    """Return cached classify score when policy generation matches."""
    if database.redis_client is None:
        return None
    try:
        from .classifier_utils import threat_feed_hash
        from .policy.deps import get_classifier_facade

        clf = get_classifier_facade()
        raw = await clf._redis_call(
            database.redis_client.get,
            get_tenant_key(f"cache:{threat_feed_hash(url)}", tenant_id=tenant_id),
        )
        if raw is CIRCUIT_OPEN or raw is None:
            return None
        gen = await get_policy_generation(tenant_id)
        return parse_cached_score(raw, gen)
    except Exception:
        logger.debug("CONNECT cache lookup failed for %s", sanitize_url_for_logging(url), exc_info=True)
        return None


async def log_connect_tunnel_audit(
    *,
    url: str,
    verdict: str,
    ja3_hash: str | None,
    user_id: str,
    client_ip: str | None,
    channel: str,
    tenant_id: str | None = None,
    record_id: str | None = None,
) -> None:
    """Log CONNECT tunnel traffic with cached or edge AI score when available.

    F-084: the row carries the CONNECT decision's reason (sidecar/app/connect_policy.py): the refusal
    ("port not allowed", "IP address destination", ...) or which list left it "not inspected (...)"."""
    from . import connect_policy

    tid = (tenant_id or get_tenant_id() or "global").strip() or "global"
    decision = await connect_policy.evaluate(url, tid)
    connect_reason = connect_policy.audit_reason(decision)
    # Refusals and the allowed tunnels below were logged by the classify route (classifier_routes):
    # once in the Activity log, with the reason.
    if decision.action == "refuse":
        return
    if verdict == "allow" and (decision.action == "tunnel" or (decision.action == "inspect" and decision.is_ip)):
        return
    if verdict != "allow":
        connect_reason = "connect_tunnel"
    score_url = connect_url_for_scoring(url)
    policy_reason = await connect_policy_bypass_reason(url, tid)
    if policy_reason:
        policy_reason = f"{connect_reason}; {policy_reason}"
        await log_and_update_wildcard(
            url=url,
            edge=None,
            heavy=None,
            final=None,
            verdict=verdict,
            ja3_hash=ja3_hash,
            user_id=user_id,
            client_ip=client_ip,
            channel=channel,
            reason=policy_reason,
            decided_by="connect_policy",
            ai_used=False,
            record_id=record_id,
        )
        return

    cached = await lookup_cached_final_score(score_url, tid)
    if cached is not None:
        await log_and_update_wildcard(
            url=url,
            edge=cached,
            heavy=None,
            final=cached,
            verdict=verdict,
            ja3_hash=ja3_hash,
            user_id=user_id,
            client_ip=client_ip,
            channel=channel,
            reason=connect_reason,
            decided_by="connect_policy",
            ai_used=False,
            record_id=record_id,
        )
        return

    edge: float | None = None
    try:
        from .classifier_metrics import TRITON_URL_EDGE
        from .policy.deps import get_classifier_facade
        from .policy.service import PolicyService

        clf = get_classifier_facade()
        edge = float(await clf.call_triton(score_url, TRITON_URL_EDGE))
        await PolicyService.write_cache(
            url=score_url,
            safe_url=sanitize_url_for_logging(score_url),
            final_score=edge,
            tenant_id=tid,
            _timing=None,
        )
    except Exception:
        logger.info(
            "CONNECT edge score unavailable for %s",
            sanitize_url_for_logging(url),
            exc_info=True,
        )

    await log_and_update_wildcard(
        url=url,
        edge=edge,
        heavy=None,
        final=edge,
        verdict=verdict,
        ja3_hash=ja3_hash,
        user_id=user_id,
        client_ip=client_ip,
        channel=channel,
        reason=connect_reason,
        decided_by="connect_policy",
        # connect_policy decided this row; an edge score is not an AI verdict.
        ai_used=False,
        record_id=record_id,
    )
