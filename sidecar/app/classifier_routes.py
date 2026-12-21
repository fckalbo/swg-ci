"""FastAPI router and /classify handler."""

import json
import logging
import re
import time
from typing import Any

import pydantic
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse, Response
from opentelemetry.propagate import extract

from .auth import Identity, get_current_identity, get_tenant_key, require_envoy_wasm_identity
from . import config, database, tracing, warn_proceed
from .appliance_setup import enforce_appliance_configured
from .block_page import _appeal_identity_for_block, block_payload_async, build_block_page_html, set_request_language
from .block_page_i18n import DECIDED_BY_VALUES
from .models import BlockPageRequest, ClassifyRequest, ClassifyResponse, TunnelAuditRequest
from .traffic_host import is_subdomain_connect_noise
from .traffic_scoring import log_connect_tunnel_audit
from .classifier_io import (
    _ClassifyPhaseTimer,
    _client_ip_from_request,
    claim_activity_record_id,
    edge_decided_by_plan_word,
    edge_row_url,
    log_and_update_wildcard,
    once_per_request_tasks,
    parse_activity_record_id,
    sanitize_url_for_logging,
)
from .classification.service import ClassifyService
from .licensing.guard import enforce_classify_license
from .policy.models import PolicyOutcome
from .policy.service import PolicyService
from .policy.source_identity import bind_classify_source
from .classifier_metrics import (
    swg_activity_record_conflict_total,
    swg_activity_record_duplicate_total,
    swg_edge_decision_rejected_total,
    swg_wasm_shadow_mismatch_total,
    record_classify_channel,
)
from .classify_inflight import classify_dedup_key, coalesce_classify

logger = logging.getLogger(__name__)

router = APIRouter()

_CLASSIFY_RATE_PREFIX = "classify_rl:"
#: ``POST /block-page`` (review P2): at most 30 pages per client address in 10 s. A person reloading a blocked
#: page, even quickly and in several tabs, stays far below (the filter asks only for navigations, not for the
#: images and scripts of a page); a reload loop reaches it within a second or two. Over it the filter shows its
#: own block page: the site stays blocked. Fixed here on purpose: no setting turns it off.
BLOCK_PAGE_RATE_LIMIT = 30
BLOCK_PAGE_RATE_WINDOW_SECONDS = 10
_BLOCK_PAGE_RATE_PREFIX = "block_page_rl:"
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


def _block_page_rate_subject(client_ip: str | None) -> str:
    """The address the filter saw, normalised; anything that is not an address shares one bucket."""
    import ipaddress

    try:
        return ipaddress.ip_address((client_ip or "").strip()).compressed
    except ValueError:
        return "unknown"


async def _enforce_block_page_rate_limit(*, tenant_id: str, client_ip: str | None) -> None:
    """Per client address, the same way and failure mode as ``_enforce_classify_rate_limit``: 429 over the
    limit, 503 when Redis cannot count, no limit when there is no Redis client. The filter treats any of
    those but a 200 as "no page" and serves its own block page (never a pass)."""
    if database.redis_client is None:
        return
    key = get_tenant_key(f"{_BLOCK_PAGE_RATE_PREFIX}{_block_page_rate_subject(client_ip)}", tenant_id=tenant_id)
    try:
        from .redis_rate_limit import redis_rate_limit_count

        count = await redis_rate_limit_count(key, BLOCK_PAGE_RATE_WINDOW_SECONDS)
    except Exception:
        logger.warning("Block page rate-limit Redis error", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate limiting temporarily unavailable",
        )
    if count > BLOCK_PAGE_RATE_LIMIT:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Block page rate limit exceeded",
            headers={"Retry-After": str(BLOCK_PAGE_RATE_WINDOW_SECONDS)},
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


async def _no_ai_unknown_verdict(*, url: str, user_id: str, peer_ip: str, identity: Identity) -> dict[str, Any]:
    """Verdict for a site policy does not know when this edition has no AI.

    ``SWG_NO_AI_UNKNOWN_ACTION``: ``allow`` (log only), ``block``, or
    ``rbi_then_allow`` (remote browser when a seat is free, otherwise allow).
    """
    action = config.SWG_NO_AI_UNKNOWN_ACTION
    if action == "block":
        return {"verdict": "block", "score": 0.9, "reason": "no_ai_unknown_blocked"}
    if action == "rbi_then_allow":
        try:
            from . import classifier_io, rbi_service

            if await classifier_io.is_rbi_available():
                tenant = (identity.tenant_id or "global").strip() or "global"
                handoff = await rbi_service.begin_saas_rbi_launch(
                    url=url,
                    user_id=user_id or "anonymous",
                    tenant_id=tenant,
                    client_ip=peer_ip,
                    decided_by="ai",
                )
                redirect = handoff.get("redirect_url") or handoff.get("connect_url")
                if handoff.get("status") in ("ok", "reuse", "preparing") and redirect:
                    out = {
                        "verdict": "rbi",
                        "score": 0.5,
                        "reason": "no_ai_unknown_rbi",
                        "redirect_url": redirect,
                    }
                    if handoff.get("preparing_html"):
                        out["block_html"] = handoff["preparing_html"]
                    return out
        except Exception:
            logger.warning("no-AI unknown: remote browser handoff failed; allowing", exc_info=True)
        return {"verdict": "allow", "score": 0.1, "reason": "no_ai_unknown_rbi_unavailable_allowed"}
    return {"verdict": "allow", "score": 0.1, "reason": "no_ai_unknown_allowed"}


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
    # W2-PF4: every block page built while answering this request is in the browser's language.
    set_request_language(classify_request.accept_language)
    start = time.time()
    _timing = _ClassifyPhaseTimer() if config.LOG_CLASSIFY_TIMING else None
    jwt_sub = identity.user_id or "anonymous"
    peer_ip = _client_ip_from_request(
        request,
        classify_request.client_ip,
        wasm_data_plane=(jwt_sub == _ENVOY_WASM_SERVICE_SUB),
    )
    tenant_id = identity.tenant_id or "global"
    # W2-PF8 (R26): one Activity row per request. Every write made while answering this request (inside
    # the classification, then again after coalescing for waiters) carries one id; the first one counts.
    background_tasks = once_per_request_tasks(background_tasks, tenant_id=tenant_id)
    user_id, _source = await bind_classify_source(
        tenant_id=tenant_id, jwt_sub=jwt_sub, client_ip=peer_ip
    )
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
    dedup_key = classify_dedup_key(
        tenant_id=tenant_id,
        url=url,
        method=method,
        channel=channel,
        ja3_hash=ja3_hash or "",
        fast=skip_ml,
    )
    # D14: a user who pressed "Continue" on a warning gets their own coalesce key, so their
    # allow is never shared with others (and others' warning never replayed to them).
    proceed_accepted = False
    if config.AI_ONLY_ACTION == "warn":
        p_tenant, p_user, p_ip = warn_proceed.proceed_identity(identity, classify_request.jwt_token, peer_ip)
        proceed_accepted = await warn_proceed.has_proceed(tenant_id=p_tenant, user_id=p_user, url=url, client_ip=p_ip)
        if proceed_accepted:
            dedup_key = f"{dedup_key}:{warn_proceed.proceed_key(p_tenant, p_user, url, p_ip)}"

    # F-084: a CONNECT is inspected, deliberately not inspected, or refused here (port, IP literal);
    # never a raw tunnel to an arbitrary port or address (sidecar/app/connect_policy.py).
    # W2-B1 (review P3-4): plain HTTP and upgrades to an IP literal follow the same IP-literal rule; the Wasm
    # filter refuses ports outside the list itself and sends every IP literal here.
    from . import connect_policy

    connect_decision = None
    refusal = None
    if (method or "").upper() == "CONNECT":
        connect_decision = await connect_policy.evaluate(url, tenant_id)
        if connect_decision.action == "refuse":
            refusal = connect_decision
    elif channel == "web":
        refusal = await connect_policy.evaluate_plain_ip(url, tenant_id)
    if refusal is not None:
        logger.info("[%s] refused %s: %s", "CONNECT" if connect_decision is not None else "HTTP", safe_url,
                    refusal.reason)
        # The Activity row is written here: the request never reaches the policy path that logs, and the
        # Wasm filter's tunnel audit skips hosts with more than two labels (CDN noise), which drops every IP
        # literal (traffic_scoring skips refusals).
        refuse_reason = refusal.reason or "connect_refused"
        decided = (
            "port_refused"
            if "port" in refuse_reason.lower()
            else "connect_policy"
        )
        background_tasks.add_task(
            log_and_update_wildcard,
            url=url,
            edge=None,
            heavy=None,
            final=None,
            verdict="block",
            ja3_hash=ja3_hash,
            user_id=user_id,
            client_ip=peer_ip,
            channel=channel,
            reason=refuse_reason,
            decided_by=decided,
            ai_used=False,
            dedup_ttl_seconds=60,
        )
        return _classify_response(
            request,
            {
                "verdict": "block",
                "score": 1.0,
                "reason": refuse_reason,
                "cacheable": False,
                "inspect": False,
                "decided_by": decided,
                "block_html": connect_policy.refusal_html(refuse_reason),
            },
            "connect_policy",
        )

    def _with_decided_by(body: Any) -> Any:
        """W2-PF12 (item 26): the answer says what decided it, as its Activity row does. The filter keeps it with
        a cached verdict (allows as well as blocks), so a cached row repeats the reason. Unchanged when the body
        already says, or when no write of this request did."""
        decided = getattr(background_tasks, "decided_by", None)
        if not decided:
            return body
        if isinstance(body, dict):
            return body if body.get("decided_by") else {**body, "decided_by": decided}
        if isinstance(body, Response) and (body.media_type or "").startswith("application/json"):
            try:
                payload = json.loads(bytes(body.body))
            except (TypeError, ValueError):
                return body
            if not isinstance(payload, dict) or payload.get("decided_by"):
                return body
            headers = {k: v for k, v in body.headers.items() if k.lower() not in ("content-length", "content-type")}
            return JSONResponse(content={**payload, "decided_by": decided}, status_code=body.status_code, headers=headers)
        return body

    def _materialize_cached(cached: dict[str, Any]) -> Any:
        body = cached.get("body") or {}
        hit_type = str(cached.get("hit_type") or "")
        return _classify_response(request, body, hit_type)

    async def _run() -> Any:
        await _enforce_classify_rate_limit(tenant_id=tenant_id, user_id=jwt_sub)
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
            proceed_accepted=proceed_accepted,
        )
        if policy_decision.outcome != PolicyOutcome.UNKNOWN:
            record_classify_channel(channel=channel, path="policy_hit")
            body = policy_decision.response
            if isinstance(body, dict):
                body = {**body, "channel": channel}
            # PR14: sidecar classify/block → amastan:events (never Wasm→Redis)
            if policy_decision.outcome == PolicyOutcome.BLOCK:
                try:
                    from .correlation.proxy_emit import schedule_proxy_block_emit

                    hdr_device = (request.headers.get("x-amastan-device-id") or "").strip() or None
                    hdr_trace = (request.headers.get("x-amastan-trace-id") or "").strip() or None
                    person = user_id if user_id and user_id != _ENVOY_WASM_SERVICE_SUB else None
                    schedule_proxy_block_emit(
                        background_tasks,
                        tenant_id=tenant_id,
                        url=url,
                        reason=policy_decision.hit_type or "block",
                        person=person,
                        device_id=hdr_device,
                        trace_id=hdr_trace,
                    )
                except Exception:
                    logger.debug("proxy.block schedule failed", exc_info=True)
            return _classify_response(request, _with_decided_by(body), policy_decision.hit_type)

        if skip_ml:
            record_classify_channel(channel=channel, path="fast_path")
            body = {
                "verdict": "allow",
                "score": 0.1,
                "reason": "fast_path_policy_unknown",
                "channel": channel,
                "cacheable": False,
            }
            background_tasks.add_task(
                log_and_update_wildcard,
                url=url,
                edge=0.1,
                heavy=None,
                final=0.1,
                verdict="allow",
                ja3_hash=ja3_hash,
                user_id=user_id,
                client_ip=peer_ip,
                channel=channel,
                decided_by="default_allow",
                ai_used=False,
            )
            return _classify_response(request, _with_decided_by(body), "fast_allow")

        if config.SWG_ML_DISABLED:
            # Edition without AI (Amastan Lite): policy decided nothing, so apply the
            # configured rule for sites the rules do not know. Never call the AI.
            body = await _no_ai_unknown_verdict(url=url, user_id=user_id, peer_ip=peer_ip, identity=identity)
            record_classify_channel(channel=channel, path="no_ai_unknown")
            body = {**body, "channel": channel}
            no_ai_decided = (
                "default_block"
                if str(body.get("verdict") or "").startswith("block")
                else ("ai" if body.get("verdict") == "rbi" else "default_allow")
            )
            background_tasks.add_task(
                log_and_update_wildcard,
                url=url,
                edge=0.1,
                heavy=None,
                final=float(body.get("score") or 0.1),
                verdict=str(body.get("verdict")),
                ja3_hash=ja3_hash,
                user_id=user_id,
                client_ip=peer_ip,
                channel=channel,
                decided_by=no_ai_decided,
                ai_used=False,
            )
            return _classify_response(request, _with_decided_by(body), "no_ai_" + str(body.get("verdict")))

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
            if str(ml_response.get("verdict") or "").strip().lower() == "block":
                try:
                    from .correlation.proxy_emit import schedule_proxy_block_emit

                    hdr_device = (request.headers.get("x-amastan-device-id") or "").strip() or None
                    hdr_trace = (request.headers.get("x-amastan-trace-id") or "").strip() or None
                    person = user_id if user_id and user_id != _ENVOY_WASM_SERVICE_SUB else None
                    schedule_proxy_block_emit(
                        background_tasks,
                        tenant_id=tenant_id,
                        url=url,
                        reason=str(ml_response.get("reason") or "ml_block"),
                        person=person,
                        device_id=hdr_device,
                        trace_id=hdr_trace,
                    )
                except Exception:
                    logger.debug("proxy.block ml schedule failed", exc_info=True)
        return _classify_response(request, _with_decided_by(ml_response), "ml_path")

    from .classify_inflight import ClassifyRequester

    result = await coalesce_classify(
        dedup_key,
        _run,
        materialize=_materialize_cached,
        requester=ClassifyRequester(
            url=url,
            identity=identity,
            jwt_raw=classify_request.jwt_token,
        ),
        tenant_id=tenant_id,
    )
    # Waiters that received a rebuilt shared block still need their own Activity row and proxy.block
    # emit (W2-C P3-2). The leader already logged inside ``_run``; the 1 s dedup suppresses the
    # duplicate for the same client while another PC still gets its own row.
    _schedule_coalesced_activity(
        result=result,
        background_tasks=background_tasks,
        url=url,
        ja3_hash=ja3_hash,
        user_id=user_id,
        peer_ip=peer_ip,
        channel=channel,
        tenant_id=tenant_id,
        request=request,
    )
    result = _with_warn_page(result, url=url, identity=identity, jwt_raw=classify_request.jwt_token, client_ip=peer_ip)
    result = _with_check_unavailable_page(
        result, url=url, identity=identity, jwt_raw=classify_request.jwt_token, method=method
    )
    if connect_decision is not None:
        result = _with_connect_flags(
            result,
            connect_decision,
            port_keyed=request.headers.get(connect_policy.PORT_KEYED_HEADER) == "1",
        )
        if connect_policy_logged_here(connect_decision) and _sidecar_verdict_label(result) == "allow":
            # "not inspected (which list)" and allow-listed IPs: logged here, for the same reason as above.
            background_tasks.add_task(
                log_and_update_wildcard,
                url=url,
                edge=None,
                heavy=None,
                final=None,
                verdict="allow",
                ja3_hash=ja3_hash,
                user_id=user_id,
                client_ip=peer_ip,
                channel=channel,
                reason=connect_policy.audit_reason(connect_decision),
                decided_by="connect_policy",
                ai_used=False,
            )
    return result


def connect_policy_logged_here(decision: Any) -> bool:
    """CONNECT decisions the classify route logs itself (an allowed tunnel the Wasm audit might drop);
    traffic_scoring.log_connect_tunnel_audit skips them so each appears once in the Activity log."""
    return decision.action == "tunnel" or (decision.action == "inspect" and decision.is_ip)


def _result_payload(result: Any) -> dict[str, Any]:
    if isinstance(result, dict):
        return result
    if isinstance(result, Response):
        try:
            body = json.loads(bytes(result.body).decode("utf-8"))
            return body if isinstance(body, dict) else {}
        except Exception:
            return {}
    return {}


def _schedule_coalesced_activity(
    *,
    result: Any,
    background_tasks: BackgroundTasks,
    url: str,
    ja3_hash: str | None,
    user_id: str,
    peer_ip: str | None,
    channel: str,
    tenant_id: str,
    request: Request,
) -> None:
    """Log Activity (+ proxy.block) for this request after coalesce (covers waiters)."""
    payload = _result_payload(result)
    verdict = str(payload.get("verdict") or "").strip().lower()
    if verdict not in {"allow", "block", "rbi", "warn"}:
        return
    decided = str(payload.get("decided_by") or "").strip() or None
    reason = payload.get("reason")
    score = payload.get("score")
    try:
        final = float(score) if score is not None else None
    except (TypeError, ValueError):
        final = None
    ai_used = bool(payload.get("ai_used")) if "ai_used" in payload else (decided == "ai")
    background_tasks.add_task(
        log_and_update_wildcard,
        url=url,
        edge=final,
        heavy=None,
        final=final,
        verdict=verdict if verdict != "warn" else "warn",
        ja3_hash=ja3_hash,
        user_id=user_id,
        client_ip=peer_ip,
        channel=channel,
        reason=str(reason) if reason else None,
        decided_by=decided,
        ai_used=ai_used,
    )
    if verdict == "block":
        try:
            from .correlation.proxy_emit import schedule_proxy_block_emit

            hdr_device = (request.headers.get("x-amastan-device-id") or "").strip() or None
            hdr_trace = (request.headers.get("x-amastan-trace-id") or "").strip() or None
            person = user_id if user_id and user_id != _ENVOY_WASM_SERVICE_SUB else None
            schedule_proxy_block_emit(
                background_tasks,
                tenant_id=tenant_id,
                url=url,
                reason=str(reason or decided or "block"),
                person=person,
                device_id=hdr_device,
                trace_id=hdr_trace,
            )
        except Exception:
            logger.debug("proxy.block waiter schedule failed", exc_info=True)


def _with_connect_flags(result: Any, decision: Any, *, port_keyed: bool) -> Any:
    """Add ``inspect`` to a CONNECT verdict (the connect_policy decision) and ``cacheable: false`` unless the
    filter may cache it (``connect_policy.connect_cacheable``: an uninspected name tunnel with inspection off,
    from a filter whose L2 key carries the port, W2-A review P3-2). A verdict already marked uncacheable (a
    per-user or degraded answer) stays uncacheable."""
    from . import connect_policy

    inspect = decision.action == "inspect"
    keep = connect_policy.connect_cacheable(decision, port_keyed=port_keyed)

    def _flags(payload: dict) -> dict:
        out = {**payload, "inspect": inspect}
        if not keep:
            out["cacheable"] = False
        return out

    if isinstance(result, dict):
        return _flags(result)
    if isinstance(result, Response) and (result.media_type or "").startswith("application/json"):
        try:
            payload = json.loads(bytes(result.body))
        except (TypeError, ValueError):
            return result
        if not isinstance(payload, dict):
            return result
        headers = {k: v for k, v in result.headers.items() if k.lower() not in ("content-length", "content-type")}
        return JSONResponse(content=_flags(payload), status_code=result.status_code, headers=headers)
    return result


def _with_warn_page(result: Any, *, url: str, identity: Identity, jwt_raw: str | None, client_ip: str | None) -> Any:
    """D14: attach this user's warning page after coalescing (the shared result carries none)."""
    body = result
    if isinstance(result, Response):
        try:
            body = json.loads(result.body)
        except (TypeError, ValueError):
            return result
    if not isinstance(body, dict) or str(body.get("verdict") or "").lower() != "warn":
        return result
    out = warn_proceed.attach_warn_page(body, url=url, identity=identity, jwt_raw=jwt_raw, client_ip=client_ip)
    if isinstance(result, Response):
        headers = {k: v for k, v in result.headers.items() if k.lower() not in ("content-length", "content-type")}
        return JSONResponse(content=out, status_code=result.status_code, headers=headers)
    return out


def _is_check_unavailable_block(body: dict[str, Any]) -> bool:
    """A fail-closed block given because the site check could not run (AI engine, Redis), with no page yet."""
    return (
        str(body.get("verdict") or "").lower() == "block"
        and body.get("fail_closed") is True
        and body.get("degraded") is True
        and not body.get("block_html")
    )


def _with_check_unavailable_page(
    result: Any, *, url: str, identity: Identity, jwt_raw: str | None, method: str | None
) -> Any:
    """W6F LABA-06: the person blocked because the site check could not run gets a page that says so
    ("could not be checked right now"), in their language, instead of the filter's policy page.

    Attached per request after coalescing: the shared outage answer carries no page (F-007, review
    P3-1). The verdict and every other field are unchanged (still fail-closed). A CONNECT has no page.
    """
    if (method or "").upper() == "CONNECT":
        return result
    body = result
    if isinstance(result, Response):
        try:
            body = json.loads(result.body)
        except (TypeError, ValueError):
            return result
    if not isinstance(body, dict) or not _is_check_unavailable_block(body):
        return result
    try:
        tenant_id, user_id = _appeal_identity_for_block(identity, jwt_raw)
        page = build_block_page_html(
            url,
            tenant_id,
            user_id,
            "",
            decided_by="degraded",
            contact=str(body.get("block_contact") or "").strip() or None,
            show_rbi=False,
        )
    except Exception:
        # Still blocked: the filter shows its own local page, as before this change.
        logger.warning("check-unavailable block page not built; the filter's local page is shown", exc_info=True)
        return result
    out = {**body, "block_html": page}
    if isinstance(result, Response):
        headers = {k: v for k, v in result.headers.items() if k.lower() not in ("content-length", "content-type")}
        return JSONResponse(content=out, status_code=result.status_code, headers=headers)
    return out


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


# Edge ingest limits match the Wasm filter (host ≤253 + digest marker, method 16, meta 64).
_EDGE_MAX_BODY_BYTES = 128 * 1024  # enough for 100 records of bounded fields
_EDGE_MAX_RECORDS = 100
_EDGE_HOST_MAX = 253 + 17  # 253 + "#xxxxxxxxxxxxxxxx" digest marker
_EDGE_METHOD_MAX = 16
_EDGE_META_MAX = 64
_EDGE_TS_SKEW_MS = 5 * 60 * 1000
_EDGE_VERDICTS = frozenset({"allow", "block", "rbi", "warn"})
# decided_by: single table in classifier_io.EDGE_DECIDED_BY_TO_PLAN (plan words + legacy aliases).
_PATH_HASH_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _reject_edge(reason: str, rejected: dict[str, int]) -> None:
    rejected[reason] = rejected.get(reason, 0) + 1
    try:
        swg_edge_decision_rejected_total.labels(reason=reason).inc()
    except Exception:
        logger.debug("edge reject metric failed", exc_info=True)


@router.post("/audit/tunnel")
async def audit_tunnel(
    request: Request,
    background_tasks: BackgroundTasks,
    identity: Identity = Depends(require_envoy_wasm_identity),
):
    """Log HTTPS CONNECT tunnel metadata for the Traffic console (Wasm fire-and-forget).

    Filter identity only (``sub=envoy-wasm``); never the DEV anonymous fallback.
    """
    try:
        data = await request.json()
        body = TunnelAuditRequest(**data)
    except (json.JSONDecodeError, pydantic.ValidationError) as exc:
        raise HTTPException(status_code=400, detail="Invalid tunnel audit payload") from exc

    jwt_sub = identity.user_id or "anonymous"
    peer_ip = _client_ip_from_request(
        request,
        body.client_ip,
        wasm_data_plane=(jwt_sub == _ENVOY_WASM_SERVICE_SUB),
    )
    user_id, _source = await bind_classify_source(
        tenant_id=identity.tenant_id or "global",
        jwt_sub=jwt_sub,
        client_ip=peer_ip,
    )
    verdict = (body.verdict or "allow").strip().lower()
    if verdict.startswith("block"):
        verdict = "block"
    elif verdict == "warn":
        verdict = "warn"  # D14: AI warning on a CONNECT without inspection — tunnel allowed, recorded as warn
    else:
        verdict = "allow"
    if is_subdomain_connect_noise(body.url):
        return {"ok": True, "skipped": "subdomain_noise"}
    # Filter ``record_id`` (32 lowercase hex) correlates tunnel + edge copies of one
    # stream. Never dedupe on client ``request_id`` / ``x-request-id``.
    record_id = None
    if isinstance(data, dict):
        try:
            record_id = parse_activity_record_id(data.get("record_id"))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if record_id:
        claim = await claim_activity_record_id(
            tenant_id=identity.tenant_id or "global",
            record_id=record_id,
            source="tunnel",
            verdict=verdict,
            decided_by="connect_policy",
        )
        if not claim.claimed:
            try:
                swg_activity_record_duplicate_total.inc()
                if claim.conflict:
                    swg_activity_record_conflict_total.inc()
                    logger.warning(
                        "activity record_id conflict rid=%s existing_verdict=%s existing_decided_by=%s "
                        "new_verdict=%s new_decided_by=%s source=tunnel",
                        record_id,
                        claim.existing_verdict,
                        claim.existing_decided_by,
                        verdict,
                        "connect_policy",
                    )
            except Exception:
                logger.debug("activity duplicate metric failed", exc_info=True)
            return {"ok": True, "skipped": "dup_record_id"}
    background_tasks.add_task(
        log_connect_tunnel_audit,
        url=body.url,
        verdict=verdict,
        ja3_hash=body.ja3_hash or None,
        user_id=user_id,
        client_ip=peer_ip,
        channel="web",
        tenant_id=identity.tenant_id,
        record_id=record_id,
    )
    return {"ok": True}


@router.post("/audit/edge-decisions")
async def audit_edge_decisions(
    request: Request,
    background_tasks: BackgroundTasks,
    identity: Identity = Depends(require_envoy_wasm_identity),
):
    """Ingest Wasm edge decision batches (W2-B2 contract) into Activity via the shared writer.

    Schema per record: ``{ts_ms, client_ip, method, host, port, path_hash, verdict,
    decided_by, status, response_flags, bytes_out, request_id, record_id}``.

    Only the Wasm filter (``sub=envoy-wasm``) may call this route. ``client_ip`` is
    taken from the body **only because** the caller is the filter: the filter reports
    the address it saw on its own downstream connection. User and tenant are never
    taken from the body; they are resolved from that address the same way classify does.
    Dedup against tunnel audit uses filter ``record_id`` (Redis SET NX, 10 minutes),
    never a client ``request_id``.
    """
    raw_len = request.headers.get("content-length")
    try:
        if raw_len is not None and int(raw_len) > _EDGE_MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="edge-decisions body too large")
    except ValueError:
        pass

    try:
        data = await request.json()
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="Invalid edge-decisions payload") from exc
    if isinstance(data, dict):
        records = data.get("records") or data.get("items") or []
    elif isinstance(data, list):
        records = data
    else:
        raise HTTPException(status_code=400, detail="Invalid edge-decisions payload")
    if not isinstance(records, list):
        raise HTTPException(status_code=400, detail="records must be a list")
    if len(records) > _EDGE_MAX_RECORDS:
        raise HTTPException(status_code=400, detail="batch must be <= 100 records")

    # Rough body size when Content-Length was absent: reject oversized JSON dumps.
    try:
        encoded = json.dumps(data, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > _EDGE_MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="edge-decisions body too large")
    except HTTPException:
        raise
    except Exception:
        pass

    tenant_id = identity.tenant_id or "global"
    jwt_sub = identity.user_id or _ENVOY_WASM_SERVICE_SUB
    accepted = 0
    rejected: dict[str, int] = {}
    import time as _time
    from datetime import datetime, timezone

    now_ms = int(_time.time() * 1000)

    for raw in records:
        if not isinstance(raw, dict):
            _reject_edge("not_object", rejected)
            continue
        host = str(raw.get("host") or "").strip().lower()
        if not host:
            _reject_edge("host_missing", rejected)
            continue
        if len(host) > _EDGE_HOST_MAX:
            _reject_edge("host_too_long", rejected)
            continue
        method = str(raw.get("method") or "GET").strip().upper()
        if len(method) > _EDGE_METHOD_MAX:
            _reject_edge("method_too_long", rejected)
            continue
        path_hash = str(raw.get("path_hash") or "").strip()
        if not _PATH_HASH_RE.fullmatch(path_hash):
            _reject_edge("path_hash", rejected)
            continue
        request_id = str(raw.get("request_id") or "").strip()
        if len(request_id) > _EDGE_META_MAX:
            _reject_edge("request_id_too_long", rejected)
            continue
        try:
            record_id = parse_activity_record_id(raw.get("record_id"))
        except ValueError:
            _reject_edge("record_id", rejected)
            continue
        flags_raw = raw.get("response_flags")
        flags = "" if flags_raw is None else str(flags_raw)
        if len(flags) > _EDGE_META_MAX:
            _reject_edge("response_flags_too_long", rejected)
            continue
        verdict = str(raw.get("verdict") or "").strip().lower()
        if verdict not in _EDGE_VERDICTS:
            _reject_edge("verdict", rejected)
            continue
        decided_raw = str(raw.get("decided_by") or "").strip()
        decided = edge_decided_by_plan_word(decided_raw)
        if decided is None:
            _reject_edge("decided_by", rejected)
            continue
        port = raw.get("port")
        try:
            port_i = int(port) if port is not None else None
        except (TypeError, ValueError):
            port_i = None
        status_code = raw.get("status")
        try:
            status_i = int(status_code) if status_code is not None else None
        except (TypeError, ValueError):
            status_i = None
        # client_ip: trust the body only because the caller is the filter (see docstring).
        client_ip = str(raw.get("client_ip") or "").strip() or None
        ts_skewed = False
        ts_ms = raw.get("ts_ms")
        try:
            ts_i = int(ts_ms) if ts_ms is not None else None
        except (TypeError, ValueError):
            ts_i = None
        if ts_i is None or abs(now_ms - ts_i) > _EDGE_TS_SKEW_MS:
            ts_skewed = True
            event_ts = datetime.now(timezone.utc)
        else:
            event_ts = datetime.fromtimestamp(ts_i / 1000.0, tz=timezone.utc)

        url = edge_row_url(host, port_i, raw.get("scheme"), method)
        # W2-PF10 (finding 21): for a verdict from the filter's cache, why it was cached (a known reason only).
        cached_raw = str(raw.get("cached_from") or "").strip()
        cached_from = cached_raw if cached_raw in DECIDED_BY_VALUES and cached_raw != "l2_cache" else None
        reason = None
        # Gateway guard refusal after an allow: keep the real outcome visible.
        if status_i == 503 and verdict == "allow":
            verdict = "block"
            reason = "refused by gateway guard (503)"
            decided = "sidecar"

        # Dedup only on filter-generated record_id (never on client request_id).
        # Claim after 503 rewrite so stored verdict matches the Activity row.
        if record_id:
            claim = await claim_activity_record_id(
                tenant_id=tenant_id,
                record_id=record_id,
                source="edge",
                verdict=verdict,
                decided_by=decided,
            )
            if not claim.claimed:
                try:
                    swg_activity_record_duplicate_total.inc()
                    if claim.conflict:
                        swg_activity_record_conflict_total.inc()
                        logger.warning(
                            "activity record_id conflict rid=%s existing_verdict=%s "
                            "existing_decided_by=%s new_verdict=%s new_decided_by=%s source=edge",
                            record_id,
                            claim.existing_verdict,
                            claim.existing_decided_by,
                            verdict,
                            decided,
                        )
                except Exception:
                    logger.debug("activity duplicate metric failed", exc_info=True)
                _reject_edge("record_dup", rejected)
                continue

        user_id, _source = await bind_classify_source(
            tenant_id=tenant_id, jwt_sub=jwt_sub, client_ip=client_ip
        )
        background_tasks.add_task(
            log_and_update_wildcard,
            url=url,
            edge=None,
            heavy=None,
            final=None,
            verdict=verdict,
            ja3_hash=None,
            user_id=user_id,
            client_ip=client_ip,
            channel="web",
            reason=reason or decided or None,
            decided_by=decided or None,
            ai_used=False,
            status=status_i,
            response_flags=flags or None,
            path_hash=path_hash,
            request_id=request_id or None,
            record_id=record_id,
            timestamp=event_ts,
            ts_skewed=ts_skewed,
            cached_from=cached_from,
        )
        accepted += 1
    return {"ok": True, "accepted": accepted, "rejected": rejected}


@router.post("/block-page")
async def edge_block_page(
    request: Request,
    identity: Identity = Depends(require_envoy_wasm_identity),
):
    """The block page for a request the Wasm filter blocked itself (W2-PF4).

    Its block list with enforce off, or a cached sidecar block: the filter holds the request and asks
    for the page of this request: the browser's language, why (what the cached verdict was decided
    by), the filter's record id as the reference, and an appeal form with a token minted now. Nothing
    is cached or shared: every call builds a new page (F-010). The filter's edge-decision record is
    the Activity row, so nothing is logged here. Filter identity only (``sub=envoy-wasm``).
    """
    try:
        data = await request.json()
        body = BlockPageRequest(**data) if isinstance(data, dict) else None
    except (json.JSONDecodeError, pydantic.ValidationError, TypeError):
        body = None
    if body is None or not body.url.strip():
        raise HTTPException(status_code=400, detail="Invalid block page request")
    # Before any page or token is built (review P2).
    await _enforce_block_page_rate_limit(tenant_id=identity.tenant_id or "global", client_ip=body.client_ip)
    set_request_language(body.accept_language)
    decided = (body.decided_by or "").strip().lower()
    if decided not in DECIDED_BY_VALUES:
        decided = "default_block"
    try:
        reference = parse_activity_record_id(body.record_id)
    except ValueError:
        reference = None
    base: dict[str, Any] = {"verdict": "block", "score": 1.0, "decided_by": decided}
    if reference:
        base["request_id"] = reference
    out = await block_payload_async(base, url=body.url.strip(), identity=identity, jwt_raw=body.jwt_token)
    return JSONResponse(
        content={"block_html": out["block_html"], "decided_by": out["decided_by"], "request_id": out["request_id"]},
        headers={"cache-control": "no-store"},
    )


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
        HTTPException: 400/500 for malformed payload; 403 when Goblin hop RBI is unavailable.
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
