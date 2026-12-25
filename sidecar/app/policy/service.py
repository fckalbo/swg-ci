"""Policy service: preamble gates and Redis cache fast path."""

from __future__ import annotations

import logging
import time
import urllib.parse
from typing import Any

from fastapi import BackgroundTasks

try:
    from ...circuit_breaker import CIRCUIT_OPEN
except ImportError:
    from circuit_breaker import CIRCUIT_OPEN

from ..auth import Identity
from .. import config, database
from ..models import ClassifyRequest
from ..classifier_io import _ClassifyPhaseTimer
from ..classifier_metrics import (
    THREAT_INTEL_JA3_SET,
    swg_classify_path_total,
    swg_policy_verdict_total,
    swg_redis_errors_total,
    total_requests,
    verdict_counter,
)
from .. import blocklist_local, warn_proceed
from ..classifier_utils import extract_hostname, normalize_hostname_idna, sanitize_url_for_logging, threat_feed_hash
from ..edge_policy import suffix_table
from ..edge_policy.suffix_compiler import CDN_CLASS_TENANT
from ..auth import get_tenant_key
from .cache_invalidation import (
    format_cached_score,
    get_classify_cache_ttl_seconds,
    get_policy_generation,
    parse_cached_score,
)
from .models import PolicyDecision, PolicyOutcome
from ..plane_isolation import (
    destination_is_linked_management_console,
    destination_is_management_plane,
)
logger = logging.getLogger(__name__)


class _DryRunBackgroundTasks:
    """Drop-in for FastAPI BackgroundTasks that records nothing (W3-C1 dry-run)."""

    def add_task(self, *args, **kwargs) -> None:  # noqa: ANN002, ANN003
        return None


def inject_rbi_session_via_flags(kwargs: dict) -> dict:
    """Identity/source wiring: tag classify Activity kwargs with via=rbi_session."""
    out = dict(kwargs)
    flags = str(out.get("response_flags") or "").strip()
    if "via=rbi_session" not in flags:
        out["response_flags"] = f"{flags},via=rbi_session" if flags else "via=rbi_session"
    return out


class _ViaRbiSessionTasks:
    """Wrap BackgroundTasks so session-origin classify logs carry via=rbi_session.

    Grant: identity/source wiring only (W3-R2 round 2). Does not change verdicts.
    """

    def __init__(self, inner: BackgroundTasks) -> None:
        self._inner = inner

    def add_task(self, func, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003
        name = getattr(func, "__name__", "") or ""
        if name in {"log_and_update_wildcard", "log_request"}:
            kwargs = inject_rbi_session_via_flags(kwargs)
        return self._inner.add_task(func, *args, **kwargs)


class _NoOpCounter:
    """Prometheus Counter stand-in that ignores labels/inc (W3-C1 dry-run)."""

    def labels(self, **_kwargs):
        return self

    def inc(self, *_args, **_kwargs) -> None:
        return None


class _ClassifyMetrics:
    """Metrics bag for classify policy paths — live or no-op for dry-run."""

    __slots__ = (
        "total_requests",
        "verdict_counter",
        "record_policy_hit",
        "record_cache_hit",
        "redis_errors",
    )

    def __init__(
        self,
        *,
        total_requests,
        verdict_counter,
        record_policy_hit,
        record_cache_hit,
        redis_errors,
    ):
        self.total_requests = total_requests
        self.verdict_counter = verdict_counter
        self.record_policy_hit = record_policy_hit
        self.record_cache_hit = record_cache_hit
        self.redis_errors = redis_errors


_NOOP_METRICS = _ClassifyMetrics(
    total_requests=_NoOpCounter(),
    verdict_counter=_NoOpCounter(),
    record_policy_hit=lambda _hit_type: None,
    record_cache_hit=lambda _hit_type: None,
    redis_errors=_NoOpCounter(),
)


def _live_metrics() -> _ClassifyMetrics:
    """Build a live bag from current module bindings (honours test monkeypatches)."""
    return _ClassifyMetrics(
        total_requests=total_requests,
        verdict_counter=verdict_counter,
        record_policy_hit=_record_policy_hit,
        record_cache_hit=_record_cache_hit,
        redis_errors=swg_redis_errors_total,
    )


def _metrics_for(dry_run: bool) -> _ClassifyMetrics:
    return _NOOP_METRICS if dry_run else _live_metrics()


def _lean_dry_run_response(base: dict) -> dict:
    """W3-C1: dry-run returns verdict shape only — no block_html, appeal token, or RBI probe."""
    out: dict = {
        "verdict": base.get("verdict"),
        "score": base.get("score"),
        "reason": base.get("reason"),
        "ai_used": bool(base.get("ai_used", False)),
    }
    if "decided_by" in base and base.get("decided_by") is not None:
        out["decided_by"] = base["decided_by"]
    if base.get("override"):
        out["override"] = True
    if "brand" in base:
        out["brand"] = base["brand"]
    if "redirect_url" in base:
        out["redirect_url"] = base.get("redirect_url") or ""
    if "scan_path" in base:
        out["scan_path"] = base["scan_path"]
    if "policy_action" in base:
        out["policy_action"] = base["policy_action"]
    return out


def _block_response(
    clf: object,
    base: dict,
    *,
    url: str,
    identity: Identity,
    jwt_raw: str | None,
    dry_run: bool,
    decided_by: str | None = None,
    ai_used: bool = False,
) -> dict:
    """Attach block_html on the live path; lean verdict-only dict when dry_run.

    Lean-only fields (``decided_by``, ``ai_used``) are attached inside the dry-run
    branch only so live ``_block_payload`` bases stay ``{verdict, score, reason, …}``.
    """
    if dry_run:
        lean = dict(base)
        if decided_by is not None:
            lean["decided_by"] = decided_by
        lean["ai_used"] = ai_used
        return _lean_dry_run_response(lean)
    return clf._block_payload(base, url=url, identity=identity, jwt_raw=jwt_raw)


def host_matches_saas_rbi(domain: str) -> bool:
    """True when hostname matches DLP_SAAS_RBI_HOSTS (exact or suffix)."""
    hosts = getattr(config, "DLP_SAAS_RBI_HOSTS", None) or frozenset()
    if not hosts or not domain:
        return False
    d = domain.strip().lower().rstrip(".")
    if d in hosts:
        return True
    return any(d.endswith("." + h) for h in hosts)


async def _rbi_decision(
    *,
    clf: object,
    url: str,
    method: str,
    score: float,
    reason: str,
    hit_type: str,
    background_tasks: BackgroundTasks,
    user_id: str,
    peer_ip: str | None,
    ja3_hash: str,
    channel: str,
    _timing: _ClassifyPhaseTimer | None,
    tenant_id: str = "global",
    dry_run: bool = False,
    metrics: _ClassifyMetrics | None = None,
) -> PolicyDecision:
    """Build SaaS RBI handoff with capacity honesty (W7).

    Never falls back to a generic admin isolation URL.
    On pool-full / create-fail: ``busy_page`` (default) or ``degrade`` if configured.
    ``dry_run`` (W3-C1): return the RBI verdict shape only — no session, pending launch,
    metrics, Activity, or cache.
    """
    from .. import rbi_service

    from_override = hit_type == "override_rbi" or reason == "override_rbi"
    from_saas = hit_type == "saas_rbi_host" or reason == "saas_rbi_host"
    if from_override:
        decided_by = "override"
        ai_used = False
        activity_reason = "override"
    elif from_saas:
        decided_by = "override"
        ai_used = False
        activity_reason = "saas_rbi_host"
    else:
        decided_by = "ai"
        ai_used = True
        activity_reason = None

    # W3-R2: traffic already inside a live remote-browser session must not open another session.
    if not dry_run:
        loop = await rbi_service.apply_session_no_loop(
            verdict="rbi",
            client_ip=peer_ip,
            tenant_id=(tenant_id or "global").strip() or "global",
            url=url,
        )
        if loop.get("via") == "rbi_session":
            background_tasks.add_task(
                rbi_service.record_session_traffic_activity,
                client_ip=peer_ip,
                tenant_id=(tenant_id or "global").strip() or "global",
                url=url,
                verdict=str(loop.get("verdict") or "allow"),
                decided_by=decided_by,
            )
            if loop.get("verdict") == "allow":
                return PolicyDecision(
                    outcome=PolicyOutcome.ALLOW,
                    response={
                        "verdict": "allow",
                        "score": score,
                        "reason": "rbi_session_no_loop",
                        "via": "rbi_session",
                        "decided_by": decided_by,
                        "ai_used": ai_used,
                    },
                    hit_type="rbi_session_no_loop",
                )

    if dry_run:
        return PolicyDecision(
            outcome=PolicyOutcome.ALLOW,
            response={
                "verdict": "rbi",
                "score": score,
                "redirect_url": "",
                "reason": reason,
                "scan_path": "rbi_isolation",
                "policy_action": "rbi",
                "decided_by": decided_by,
                "ai_used": ai_used,
            },
            hit_type=hit_type,
        )

    metrics = metrics or _live_metrics()
    metrics.total_requests.labels(method=method, endpoint="/classify").inc()

    async def _settle(*, scan_path: str, action: str, verdict: str = "ALLOW") -> None:
        try:
            from ..dlp.verdict import settle_dlp_event
            import uuid

            await settle_dlp_event(
                correlation_id=f"rbi-{uuid.uuid4().hex[:16]}",
                tenant_id="global",
                lic_id="open-core",
                user_id=user_id or "anonymous",
                channel="web",
                verdict=verdict,
                triggered_rule="saas_rbi_handoff",
                risk_action="alert",
                dest_host=extract_hostname(url) or "",
                scan_path=scan_path,
                action=action,
                severity="info",
            )
        except Exception as exc:  # noqa: BLE001 — never fail classify on ledger
            logger.warning("rbi settle failed path=%s: %s", scan_path, exc)

    try:
        # F-029: return a Preparing page at once; Goblin create runs in the background.
        handoff = await rbi_service.begin_saas_rbi_launch(
            url=url,
            user_id=user_id or "anonymous",
            tenant_id=(tenant_id or "global").strip() or "global",
            client_ip=peer_ip,
            decided_by=(
                "override"
                if (hit_type == "override_rbi" or reason == "override_rbi" or hit_type == "saas_rbi_host" or reason == "saas_rbi_host")
                else "ai"
            ),
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("SaaS RBI handoff failed: %s", exc)
        handoff = {
            "status": "create_failed",
            "active": 0,
            "max_sessions": max(1, int(config.RBI_MAX_SESSIONS)),
        }

    status = str(handoff.get("status") or "")
    # N7: ai_used is true only when a model ran. Operator override_rbi and configured
    # DLP_SAAS_RBI_HOSTS isolation never call Triton.
    # Activity plainReason.js byDecided keys: block_list, allow_list, suffix_allow,
    # override, category, sector_pack, ai, default_allow, default_block, connect_policy,
    # port_refused, degraded, l2_cache. None names configured SaaS isolation; nearest
    # existing non-AI forced-policy label is ``override`` (Forced verdict override).
    redirect = handoff.get("redirect_url") or handoff.get("connect_url")
    if status in ("ok", "reuse", "preparing") and redirect:
        metrics.verdict_counter.labels(verdict="rbi").inc()
        background_tasks.add_task(
            clf.log_and_update_wildcard,
            url=url,
            edge=score,
            heavy=score,
            final=score,
            verdict="rbi",
            ja3_hash=ja3_hash,
            user_id=user_id,
            client_ip=peer_ip,
            channel=channel,
            reason=activity_reason,
            decided_by=decided_by,
            ai_used=ai_used,
        )
        background_tasks.add_task(
            _settle, scan_path="rbi_isolation", action="rbi", verdict="ALLOW"
        )
        # Ready hop URLs are remembered inside the async launch runner; preparing has no hop yet.
        if status in ("ok", "reuse") and handoff.get("connect_url"):
            try:
                from ..rbi_pending import remember_rbi_launch

                await remember_rbi_launch(
                    connect_url=str(handoff["connect_url"]),
                    client_ip=peer_ip,
                    device_id=None,
                    dest_host=extract_hostname(url) or "",
                    tenant_id="global",
                    requester_user_id=user_id or "anonymous",
                )
            except Exception:  # noqa: BLE001
                logger.debug("rbi_pending remember skipped", exc_info=True)
        clf._timing_emit(_timing, reason, url=url, mongo_background_scheduled=True)
        metrics.record_policy_hit(hit_type)
        response = {
            "verdict": "rbi",
            "score": score,
            "redirect_url": redirect,
            "reason": reason if status in ("ok", "preparing") else f"{reason}_reuse",
            "scan_path": "rbi_isolation",
            "policy_action": "rbi",
            "rbi_reuse": status == "reuse",
            "decided_by": decided_by,
        }
        if handoff.get("preparing_html"):
            response["block_html"] = handoff["preparing_html"]
        if from_override:
            response["override"] = True
        return PolicyDecision(
            outcome=PolicyOutcome.ALLOW,
            response=response,
            hit_type=hit_type,
        )

    active = int(handoff.get("active") or 0)
    max_sessions = int(handoff.get("max_sessions") or max(1, int(config.RBI_MAX_SESSIONS)))
    overflow = (getattr(config, "RBI_OVERFLOW_ACTION", None) or "busy_page").strip().lower()

    if overflow == "degrade":
        rbi_service.saas_rbi_overflow_degraded_total.inc()
        metrics.verdict_counter.labels(verdict="allow").inc()
        background_tasks.add_task(
            clf.log_and_update_wildcard,
            url=url,
            edge=score,
            heavy=score,
            final=score,
            verdict="allow",
            ja3_hash=ja3_hash,
            user_id=user_id,
            client_ip=peer_ip,
            channel=channel,
            decided_by="degraded",
            ai_used=False,
        )
        background_tasks.add_task(
            _settle,
            scan_path="rbi_overflow_degraded",
            action="rbi_overflow_degraded",
            verdict="ALLOW",
        )
        clf._timing_emit(_timing, "rbi_overflow_degraded", url=url, mongo_background_scheduled=True)
        metrics.record_policy_hit("rbi_overflow_degraded")
        return PolicyDecision(
            outcome=PolicyOutcome.ALLOW,
            response={
                "verdict": "allow",
                "score": score,
                "reason": "rbi_overflow_degraded",
                "scan_path": "rbi_overflow_degraded",
                "policy_action": "allow_detect",
                "degraded": True,
                "cacheable": False,
                "rbi_active": active,
                "rbi_max_sessions": max_sessions,
            },
            hit_type="rbi_overflow_degraded",
        )

    rbi_service.saas_rbi_capacity_full_total.inc()
    metrics.verdict_counter.labels(verdict="block").inc()
    busy_reason = str(handoff.get("reason") or "max_sessions")
    busy_locale: str | None = None
    try:
        from ..block_page import _REQUEST_LANGUAGE
        from ..block_page_i18n import pick_locale

        busy_locale = pick_locale(_REQUEST_LANGUAGE.get())
    except Exception:  # noqa: BLE001
        busy_locale = None
    busy_html = rbi_service.capacity_busy_html(
        active=active,
        max_sessions=max_sessions,
        target_url=url,
        reason=busy_reason,
        locale=busy_locale,
    )
    background_tasks.add_task(
        clf.log_and_update_wildcard,
        url=url,
        edge=score,
        heavy=score,
        final=score,
        verdict="block",
        ja3_hash=ja3_hash,
        user_id=user_id,
        client_ip=peer_ip,
        channel=channel,
        decided_by="degraded",
        ai_used=False,
    )
    background_tasks.add_task(
        _settle,
        scan_path="rbi_capacity_full",
        action="capacity_full",
        verdict="ALLOW",
    )
    clf._timing_emit(_timing, "rbi_capacity_full", url=url, mongo_background_scheduled=True)
    metrics.record_policy_hit("rbi_capacity_full")
    return PolicyDecision(
        outcome=PolicyOutcome.BLOCK,
        response={
            "verdict": "block",
            "score": score,
            "reason": "rbi_capacity_full",
            "scan_path": "rbi_capacity_full",
            "policy_action": "busy_page",
            "block_html": busy_html,
            "rbi_active": active,
            "rbi_max_sessions": max_sessions,
        },
        hit_type="rbi_capacity_full",
    )


# Per-worker dedup for optional whitelist traffic logs (classify path stays sync-free of Redis/Mongo).
_wl_traffic_log_until: dict[str, float] = {}
_WL_TRAFFIC_LOG_MAX_KEYS = 8192


def _should_schedule_whitelist_traffic_log(tenant_id: str | None, domain: str | None) -> bool:
    """True when LOG_WHITELIST_HITS is on and this worker has not logged domain recently."""
    if not config.LOG_WHITELIST_HITS:
        return False
    d = (domain or "").strip().lower()
    if not d:
        return True
    ttl = int(getattr(config, "LOG_WHITELIST_HITS_DEDUP_SECONDS", 300) or 0)
    if ttl <= 0:
        return True
    tid = (tenant_id or "global").strip() or "global"
    key = f"{tid}:{d}"
    now = time.monotonic()
    until = _wl_traffic_log_until.get(key)
    if until is not None and until > now:
        return False
    if len(_wl_traffic_log_until) >= _WL_TRAFFIC_LOG_MAX_KEYS:
        # Drop expired entries; if still full, clear oldest half.
        alive = {k: v for k, v in _wl_traffic_log_until.items() if v > now}
        if len(alive) >= _WL_TRAFFIC_LOG_MAX_KEYS:
            for k, _ in sorted(alive.items(), key=lambda kv: kv[1])[: len(alive) // 2]:
                alive.pop(k, None)
        _wl_traffic_log_until.clear()
        _wl_traffic_log_until.update(alive)
    _wl_traffic_log_until[key] = now + ttl
    return True


def _facade():
    from .deps import get_classifier_facade

    return get_classifier_facade()


async def _redis_circuit_open_response_for(identity: Identity):
    """Tenant-aware degraded response when Redis circuit breaker is open."""
    clf = _facade()
    tenant_id = (identity.tenant_id or "global").strip() or "global"
    return await clf._degraded_classify_response_for_tenant(
        "redis_open",
        tenant_id,
        degraded_header="redis_open",
    )


async def _with_timed_rule_flag(
    response: dict[str, Any], *, domain: str, tenant_id: str, kinds: tuple[str, ...]
) -> dict[str, Any]:
    """W11 s05b round 2: an allow that rests on a rule with an end time (or where that cannot be read) is for this
    request only (``cacheable: false``), so the edge never caches it past the end time (``allow_rests_on_timed_rule``)."""
    from .repository import allow_rests_on_timed_rule

    if await allow_rests_on_timed_rule(domain, tenant_id=tenant_id, kinds=kinds):
        return {**response, "cacheable": False}
    return response


def _record_policy_hit(hit_type: str) -> None:
    swg_policy_verdict_total.labels(hit_type=hit_type).inc()
    swg_classify_path_total.labels(path="policy_hit").inc()


def _record_cache_hit(hit_type: str) -> None:
    swg_policy_verdict_total.labels(hit_type=hit_type).inc()
    swg_classify_path_total.labels(path="cache_hit").inc()


def record_ml_path() -> None:
    """Call when policy and cache did not resolve the URL and ML scoring runs."""
    swg_policy_verdict_total.labels(hit_type="unknown").inc()
    swg_classify_path_total.labels(path="ml_path").inc()


class PolicyService:
    """Deterministic policy evaluation (lists, overrides, cache) before ML."""

    @staticmethod
    async def decide(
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
        proceed_accepted: bool | None = None,
        dry_run: bool = False,
    ) -> PolicyDecision:
        """Run preamble policy gates. Returns ``UNKNOWN`` when caller should continue to cache/ML.

        Order (D14): lists / threat / overrides → this user's "Continue" on a warning → score cache.
        ``proceed_accepted`` lets the caller pass a lookup it already made (``None`` = look it up).
        ``dry_run`` (W3-C1): no Activity/cache/coalesce writes; a no-op metrics facade
        is passed down so counters and policy-hit records never bump; block paths return
        a lean verdict dict (no ``block_html``, appeal token, or RBI availability probe).
        """
        if dry_run:
            background_tasks = _DryRunBackgroundTasks()  # type: ignore[assignment]
        metrics = _metrics_for(dry_run)
        # W3-R2: every in-session classify Activity row carries via=rbi_session.
        if not dry_run and peer_ip:
            from .. import rbi_service as _rbi_svc

            _sess = await _rbi_svc.find_active_session_by_ip(
                peer_ip,
                tenant_id=(getattr(identity, "tenant_id", None) or "global"),
            )
            if _sess is not None:
                background_tasks = _ViaRbiSessionTasks(background_tasks)  # type: ignore[assignment]
        preamble = await PolicyService.evaluate_preamble(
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
            dry_run=dry_run,
            metrics=metrics,
        )
        if preamble.outcome != PolicyOutcome.UNKNOWN:
            return preamble
        if proceed_accepted is None:
            tenant_id, end_user, ip = warn_proceed.proceed_identity(identity, classify_request.jwt_token, peer_ip)
            proceed_accepted = await warn_proceed.has_proceed(
                tenant_id=tenant_id, user_id=end_user, url=url, client_ip=ip
            )
        if proceed_accepted:
            metrics.total_requests.labels(method=method, endpoint="/classify").inc()
            metrics.verdict_counter.labels(verdict=warn_proceed.ACCEPTED_REASON).inc()
            background_tasks.add_task(
                _facade().log_and_update_wildcard,
                url=url,
                edge=None,
                heavy=None,
                final=None,
                verdict="allow",
                ja3_hash=ja3_hash,
                user_id=user_id,
                client_ip=peer_ip,
                channel=classify_request.channel,
                reason=warn_proceed.ACCEPTED_REASON,
                decided_by="default_allow",
                ai_used=False,
            )
            metrics.record_policy_hit(warn_proceed.ACCEPTED_REASON)
            return PolicyDecision(
                outcome=PolicyOutcome.ALLOW,
                response=warn_proceed.accepted_response(),
                hit_type=warn_proceed.ACCEPTED_REASON,
            )
        return await PolicyService.evaluate_cache(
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
            dry_run=dry_run,
            metrics=metrics,
        )

    @staticmethod
    async def evaluate_preamble(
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
        dry_run: bool = False,
        metrics: _ClassifyMetrics | None = None,
    ) -> PolicyDecision:
        """Blocklist, whitelist, override, JA3, CONNECT, pilot demo — no Redis score cache."""
        clf = _facade()
        channel = classify_request.channel
        metrics = metrics or _metrics_for(dry_run)
        if config.PILOT_DEMO_RBI and config.PILOT_DEMO_RBI_MARKER in url:
            demo_score = 0.55
            if dry_run:
                return PolicyDecision(
                    outcome=PolicyOutcome.ALLOW,
                    response={
                        "verdict": "rbi",
                        "score": demo_score,
                        "redirect_url": "",
                        "reason": "pilot_demo_rbi",
                        "decided_by": "ai",
                        "ai_used": False,
                    },
                    hit_type="pilot_demo_rbi",
                )
            metrics.total_requests.labels(method=method, endpoint="/classify").inc()
            metrics.verdict_counter.labels(verdict="rbi").inc()
            background_tasks.add_task(
                clf.log_and_update_wildcard,
                url=url,
                edge=demo_score,
                heavy=demo_score,
                final=demo_score,
                verdict="rbi",
                ja3_hash=ja3_hash,
                user_id=user_id,
                client_ip=peer_ip,
                channel=channel,
                decided_by="ai",
                ai_used=False,
            )
            clf._timing_emit(_timing, "pilot_demo_rbi", url=url, mongo_background_scheduled=True)
            redirect = None
            preparing_html = None
            try:
                from .. import rbi_service

                tenant = (identity.tenant_id or "global").strip() or "global"
                handoff = await rbi_service.begin_saas_rbi_launch(
                    url=url,
                    user_id=user_id or "anonymous",
                    tenant_id=tenant,
                    client_ip=peer_ip,
                    decided_by="ai",
                )
                if handoff.get("status") in ("ok", "reuse", "preparing"):
                    redirect = handoff.get("redirect_url") or handoff.get("connect_url")
                    preparing_html = handoff.get("preparing_html")
            except Exception:
                redirect = None
            metrics.record_policy_hit("pilot_demo_rbi")
            response = {
                "verdict": "rbi",
                "score": demo_score,
                "redirect_url": redirect or "",
                "reason": "pilot_demo_rbi",
            }
            if preparing_html:
                response["block_html"] = preparing_html
            return PolicyDecision(
                outcome=PolicyOutcome.ALLOW,
                response=response,
                hit_type="pilot_demo_rbi",
            )

        if await destination_is_management_plane(url):
            metrics.total_requests.labels(method=method, endpoint="/classify").inc()
            metrics.verdict_counter.labels(verdict="block").inc()
            background_tasks.add_task(
                clf.log_and_update_wildcard,
                url=url,
                edge=1.0,
                heavy=1.0,
                final=1.0,
                verdict="block",
                ja3_hash=ja3_hash,
                user_id=user_id,
                client_ip=peer_ip,
                channel=channel,
                decided_by="default_block",
                ai_used=False,
            )
            clf._timing_mark(_timing, "plane_isolation_block")
            clf._timing_emit(_timing, "block_plane_isolation", url=url, mongo_background_scheduled=True)
            metrics.record_policy_hit("plane_isolation")
            return PolicyDecision(
                outcome=PolicyOutcome.BLOCK,
                response=_block_response(
                    clf,
                    {"verdict": "block", "score": 1.0, "reason": "plane_isolation"},
                    url=url,
                    identity=identity,
                    jwt_raw=classify_request.jwt_token,
                    dry_run=dry_run,
                    decided_by="default_block",
                    ai_used=False,
                ),
                hit_type="plane_isolation",
            )

        if await destination_is_linked_management_console(url):
            metrics.total_requests.labels(method=method, endpoint="/classify").inc()
            metrics.verdict_counter.labels(verdict="allow").inc()
            clf._timing_mark(_timing, "management_console_allow")
            clf._timing_emit(_timing, "allow_management_console", url=url, mongo_background_scheduled=False)
            metrics.record_policy_hit("management_console")
            return PolicyDecision(
                outcome=PolicyOutcome.ALLOW,
                response={"verdict": "allow", "score": 0.0, "reason": "management_console"},
                hit_type="management_console",
            )

        if ja3_hash and ja3_hash in THREAT_INTEL_JA3_SET:
            logger.warning("[JA3 Block] Malicious fingerprint: %s", ja3_hash)
            metrics.total_requests.labels(method=method, endpoint="/classify").inc()
            metrics.verdict_counter.labels(verdict="block_ja3").inc()
            background_tasks.add_task(
                clf.log_and_update_wildcard,
                url=url,
                edge=1.0,
                heavy=1.0,
                final=1.0,
                verdict="block",
                ja3_hash=ja3_hash,
                user_id=user_id,
                client_ip=peer_ip,
                channel=channel,
                decided_by="default_block",
                ai_used=False,
            )
            clf._timing_mark(_timing, "ja3_block_path")
            clf._timing_emit(_timing, "block_ja3", url=url, mongo_background_scheduled=True)
            metrics.record_policy_hit("ja3")
            return PolicyDecision(
                outcome=PolicyOutcome.BLOCK,
                response=_block_response(
                    clf,
                    {"verdict": "block", "score": 1.0, "reason": "malicious_ja3"},
                    url=url,
                    identity=identity,
                    jwt_raw=classify_request.jwt_token,
                    dry_run=dry_run,
                    decided_by="default_block",
                    ai_used=False,
                ),
                hit_type="ja3",
            )

        tenant_id = (identity.tenant_id or "global").strip() or "global"
        domain = normalize_hostname_idna(extract_hostname(url) or "")
        from .repository import PolicyRedisBatch, blocklist_from_batch, whitelist_from_batch

        redis_batch = await PolicyRedisBatch.load(
            url,
            tenant_id=tenant_id,
            include_whitelist=method != "CONNECT",
            redis_errors=metrics.redis_errors,
        )
        # FA-080: manual override trumps blocklist (checked before blocklist)
        # E1: override may be allow|block|rbi — rbi evaluated here before any generic allow.
        override_early = redis_batch.override
        if override_early and override_early is not CIRCUIT_OPEN:
            if override_early == "allow":
                metrics.total_requests.labels(method=method, endpoint="/classify").inc()
                metrics.verdict_counter.labels(verdict="allow_override").inc()
                background_tasks.add_task(
                    clf.log_and_update_wildcard,
                    url=url,
                    edge=0.0,
                    heavy=None,
                    final=0.0,
                    verdict="allow",
                    ja3_hash=ja3_hash,
                    user_id=user_id,
                    client_ip=peer_ip,
                    channel=channel,
                    reason="override",
                    decided_by="override",
                    ai_used=False,
                )
                clf._timing_emit(_timing, "allow_override", url=url, mongo_background_scheduled=True)
                metrics.record_policy_hit("override_allow")
                return PolicyDecision(
                    outcome=PolicyOutcome.ALLOW,
                    # reason on the body: coalesce waiters log Activity from the response (N13).
                    response=await _with_timed_rule_flag(
                        {
                            "verdict": "allow",
                            "score": 0.0,
                            "override": True,
                            "decided_by": "override",
                            "reason": "override",
                        },
                        domain=domain,
                        tenant_id=tenant_id,
                        kinds=("override",),
                    ),
                    hit_type="override_allow",
                )
            if override_early == "rbi":
                return await _rbi_decision(
                    clf=clf,
                    url=url,
                    method=method,
                    score=0.55,
                    reason="override_rbi",
                    hit_type="override_rbi",
                    background_tasks=background_tasks,
                    user_id=user_id,
                    peer_ip=peer_ip,
                    ja3_hash=ja3_hash,
                    channel=channel,
                    _timing=_timing,
                    tenant_id=tenant_id,
                    dry_run=dry_run,
                    metrics=metrics,
                )
            metrics.total_requests.labels(method=method, endpoint="/classify").inc()
            metrics.verdict_counter.labels(verdict="block_override").inc()
            background_tasks.add_task(
                clf.log_and_update_wildcard,
                url=url,
                edge=1.0,
                heavy=1.0,
                final=1.0,
                verdict="block",
                ja3_hash=ja3_hash,
                user_id=user_id,
                client_ip=peer_ip,
                channel=channel,
                reason="override",
                decided_by="override",
                ai_used=False,
            )
            clf._timing_emit(_timing, "block_override", url=url, mongo_background_scheduled=True)
            metrics.record_policy_hit("override_block")
            return PolicyDecision(
                outcome=PolicyOutcome.BLOCK,
                response=_block_response(
                    clf,
                    {
                        "verdict": "block",
                        "score": 1.0,
                        "override": True,
                        "decided_by": "override",
                        "reason": "override",
                    },
                    url=url,
                    identity=identity,
                    jwt_raw=classify_request.jwt_token,
                    dry_run=dry_run,
                ),
                hit_type="override_block",
            )

        # E1: config SaaS RBI host list — before whitelist/suffix allow (isolation over generic allow).
        if domain and host_matches_saas_rbi(domain):
            return await _rbi_decision(
                clf=clf,
                url=url,
                method=method,
                score=0.55,
                reason="saas_rbi_host",
                hit_type="saas_rbi_host",
                background_tasks=background_tasks,
                user_id=user_id,
                peer_ip=peer_ip,
                ja3_hash=ja3_hash,
                channel=channel,
                _timing=_timing,
                tenant_id=tenant_id,
                dry_run=dry_run,
                metrics=metrics,
            )

        # Brand lookalike / digit-homoglyph (after override so allow override can exempt FPs)
        if domain and config.BRAND_LOOKALIKE_ENABLED:
            from .brand_lookalike import match_brand_lookalike

            brand = match_brand_lookalike(domain)
            if brand:
                logger.info("[BrandLookalike] Blocking %s (brand=%s)", safe_url, brand)
                metrics.total_requests.labels(method=method, endpoint="/classify").inc()
                metrics.verdict_counter.labels(verdict="block_brand_lookalike").inc()
                background_tasks.add_task(
                    clf.log_and_update_wildcard,
                    url=url,
                    edge=1.0,
                    heavy=1.0,
                    final=1.0,
                    verdict="block",
                    ja3_hash=ja3_hash,
                    user_id=user_id,
                    client_ip=peer_ip,
                    channel=channel,
                    decided_by="category",
                    ai_used=False,
                )
                from ..notifications.producers import count_lookalike_block

                background_tasks.add_task(count_lookalike_block)  # W8 bell Security row (Redis hourly count)
                clf._timing_emit(_timing, "block_brand_lookalike", url=url, mongo_background_scheduled=True)
                metrics.record_policy_hit("brand_lookalike")
                return PolicyDecision(
                    outcome=PolicyOutcome.BLOCK,
                    response=_block_response(
                        clf,
                        {
                            "verdict": "block",
                            "score": 1.0,
                            "reason": "brand_lookalike",
                            "brand": brand,
                        },
                        url=url,
                        identity=identity,
                        jwt_raw=classify_request.jwt_token,
                        dry_run=dry_run,
                    ),
                    hit_type="brand_lookalike",
                )

        blocklist_result = await blocklist_from_batch(redis_batch, url, tenant_id=tenant_id)
        clf._timing_mark(_timing, "redis_is_blocklisted")
        if blocklist_result is CIRCUIT_OPEN:
            await blocklist_local.ensure_tenant_loaded(tenant_id)
            if blocklist_local.requires_live_redis(tenant_id):
                from .tenant_config import get_tenant_fail_open

                clf._timing_emit(_timing, "redis_degraded_blocklist", url=url, mongo_background_scheduled=False)
                metrics.record_policy_hit("redis_degraded_blocklist")
                fail_open = await get_tenant_fail_open(tenant_id)
                return PolicyDecision(
                    outcome=PolicyOutcome.ALLOW if fail_open else PolicyOutcome.BLOCK,
                    response=await clf._degraded_classify_response_for_tenant(
                        "redis_degraded_blocklist",
                        tenant_id,
                        degraded_header="redis_degraded_blocklist",
                    ),
                    hit_type="redis_degraded_blocklist",
                )
            if domain and blocklist_local.is_domain_blocklisted(tenant_id, domain):
                blocklist_result = True
            else:
                blocklist_result = False
        if (
            not blocklist_result
            and method == "CONNECT"
            and domain
            and config.BLOCKLIST_LOCAL_ENABLED
        ):
            await blocklist_local.ensure_tenant_loaded(tenant_id)
            if not blocklist_local.is_domain_blocklisted(tenant_id, domain):
                from .repository import is_blocklist_domain_live

                if await is_blocklist_domain_live(tenant_id, domain):
                    blocklist_result = True
        if blocklist_result:
            logger.info("[Blocklist] Domain blocked: %s", safe_url)
            metrics.total_requests.labels(method=method, endpoint="/classify").inc()
            metrics.verdict_counter.labels(verdict="block_blocklist").inc()
            background_tasks.add_task(
                clf.log_and_update_wildcard,
                url=url,
                edge=1.0,
                heavy=1.0,
                final=1.0,
                verdict="block",
                ja3_hash=ja3_hash,
                user_id=user_id,
                client_ip=peer_ip,
                channel=channel,
                decided_by="block_list",
                ai_used=False,
            )
            clf._timing_emit(_timing, "block_blocklist", url=url, mongo_background_scheduled=True)
            metrics.record_policy_hit("blocklist")
            return PolicyDecision(
                outcome=PolicyOutcome.BLOCK,
                response=_block_response(
                    clf,
                    {"verdict": "block", "score": 1.0, "reason": "blocklisted"},
                    url=url,
                    identity=identity,
                    jwt_raw=classify_request.jwt_token,
                    dry_run=dry_run,
                    decided_by="block_list",
                    ai_used=False,
                ),
                hit_type="blocklist",
            )

        if domain and suffix_table.lookup_block(domain):
            logger.info("[Suffix] Domain blocked by suffix rule: %s", domain)
            metrics.total_requests.labels(method=method, endpoint="/classify").inc()
            metrics.verdict_counter.labels(verdict="block_suffix").inc()
            background_tasks.add_task(
                clf.log_and_update_wildcard,
                url=url,
                edge=1.0,
                heavy=1.0,
                final=1.0,
                verdict="block",
                ja3_hash=ja3_hash,
                user_id=user_id,
                client_ip=peer_ip,
                channel=channel,
                decided_by="block_list",
                ai_used=False,
            )
            clf._timing_emit(_timing, "block_suffix", url=url, mongo_background_scheduled=True)
            metrics.record_policy_hit("suffix_block")
            return PolicyDecision(
                outcome=PolicyOutcome.BLOCK,
                response=_block_response(
                    clf,
                    {"verdict": "block", "score": 1.0, "reason": "suffix_blocklisted"},
                    url=url,
                    identity=identity,
                    jwt_raw=classify_request.jwt_token,
                    dry_run=dry_run,
                    decided_by="block_list",
                    ai_used=False,
                ),
                hit_type="suffix_block",
            )

        # W2-PF29 / N27: Wasm BlockExact (block list + category) always forwards to
        # /classify for the block page. Match Wasm precedence: override >
        # block_exact (block list + category) > allow_list. Check categories after
        # suffix block and before identity SaaS / allow_list / CONNECT early allow.
        if domain:
            from ..categories.service import is_domain_category_blocked

            if await is_domain_category_blocked(tenant_id, domain):
                logger.info("[Category] Domain blocked by category: %s", safe_url)
                metrics.total_requests.labels(method=method, endpoint="/classify").inc()
                metrics.verdict_counter.labels(verdict="block_category").inc()
                background_tasks.add_task(
                    clf.log_and_update_wildcard,
                    url=url,
                    edge=1.0,
                    heavy=1.0,
                    final=1.0,
                    verdict="block",
                    ja3_hash=ja3_hash,
                    user_id=user_id,
                    client_ip=peer_ip,
                    channel=channel,
                    decided_by="category",
                    ai_used=False,
                )
                clf._timing_emit(_timing, "block_category", url=url, mongo_background_scheduled=True)
                metrics.record_policy_hit("category_block")
                return PolicyDecision(
                    outcome=PolicyOutcome.BLOCK,
                    response=_block_response(
                        clf,
                        {
                            "verdict": "block",
                            "score": 1.0,
                            "reason": "category_blocked",
                            "decided_by": "category",
                            "ai_used": False,
                        },
                        url=url,
                        identity=identity,
                        jwt_raw=classify_request.jwt_token,
                        dry_run=dry_run,
                        decided_by="category",
                        ai_used=False,
                    ),
                    hit_type="category_block",
                )

        if domain:
            from ..identity_saas_allow import host_is_identity_saas

            if host_is_identity_saas(domain):
                metrics.total_requests.labels(method=method, endpoint="/classify").inc()
                metrics.verdict_counter.labels(verdict="allow_identity_saas").inc()
                clf._timing_mark(_timing, "allow_identity_saas")
                clf._timing_emit(_timing, "allow_identity_saas", url=url, mongo_background_scheduled=False)
                metrics.record_policy_hit("identity_saas_allow")
                return PolicyDecision(
                    outcome=PolicyOutcome.ALLOW,
                    response={"verdict": "allow", "score": 0.0, "reason": "identity_saas_allow"},
                    hit_type="identity_saas_allow",
                )

        if method == "CONNECT":
            from ..traffic_scoring import log_connect_tunnel_audit

            metrics.total_requests.labels(method=method, endpoint="/classify").inc()
            metrics.verdict_counter.labels(verdict="allow").inc()
            clf._timing_mark(_timing, "connect_tunnel")
            clf._timing_emit(_timing, "connect_allow", url=url, mongo_background_scheduled=True)
            metrics.record_policy_hit("connect")
            background_tasks.add_task(
                log_connect_tunnel_audit,
                url=url,
                verdict="allow",
                ja3_hash=ja3_hash,
                user_id=user_id,
                client_ip=peer_ip,
                channel=channel,
                tenant_id=identity.tenant_id,
            )
            return PolicyDecision(
                outcome=PolicyOutcome.ALLOW,
                response={
                    "verdict": "allow",
                    "score": 0.0,
                    "reason": "connect_tunnel",
                    "decided_by": "connect_policy",
                },
                hit_type="connect",
            )

        clf._timing_mark(_timing, "sync_preamble")
        if method == "CONNECT":
            whitelist_result = False
        else:
            whitelist_result = await whitelist_from_batch(redis_batch, url, tenant_id=tenant_id)
        clf._timing_mark(_timing, "redis_is_whitelisted")
        if whitelist_result is CIRCUIT_OPEN:
            clf._timing_emit(_timing, "redis_circuit_open_whitelist", url=url, mongo_background_scheduled=True)
            metrics.record_policy_hit("redis_circuit_open")
            background_tasks.add_task(
                clf.log_and_update_wildcard,
                url=url,
                edge=0.0,
                heavy=None,
                final=0.0,
                verdict="allow",
                ja3_hash=ja3_hash,
                user_id=user_id,
                client_ip=peer_ip,
                channel=channel,
                decided_by="degraded",
                ai_used=False,
            )
            return PolicyDecision(
                outcome=PolicyOutcome.ALLOW,
                response=await _redis_circuit_open_response_for(identity),
                hit_type="redis_circuit_open",
            )
        if whitelist_result:
            metrics.total_requests.labels(method=method, endpoint="/classify").inc()
            metrics.verdict_counter.labels(verdict="allow_whitelist").inc()
            clf._timing_mark(_timing, "allow_whitelist")
            clf._timing_emit(
                _timing,
                "allow_whitelist",
                url=url,
                mongo_background_scheduled=True,
            )
            metrics.record_policy_hit("whitelist")
            background_tasks.add_task(
                clf.log_and_update_wildcard,
                url=url,
                edge=0.0,
                heavy=None,
                final=0.0,
                verdict="allow",
                ja3_hash=ja3_hash,
                user_id=user_id,
                client_ip=peer_ip,
                channel=channel,
                reason="whitelist",
                decided_by="allow_list",
                ai_used=False,
            )
            return PolicyDecision(
                outcome=PolicyOutcome.ALLOW,
                response=await _with_timed_rule_flag(
                    {"verdict": "allow", "score": 0.0, "reason": "whitelist"},
                    domain=domain,
                    tenant_id=tenant_id,
                    kinds=("allow", "wildcard"),
                ),
                hit_type="whitelist",
            )

        suffix_hit = suffix_table.lookup_allow_match(domain) if domain else None
        suffix_response = None
        if suffix_hit is not None and suffix_hit.cdn_class == CDN_CLASS_TENANT:
            # W11 s07a round 2: a tenant suffix is an operator's wildcard base, in the table the last publish left.
            # It allows only while that base's wildcard is active (unreadable: not); an ended base does not fall
            # back to a shorter one, the request goes on to the checks below. One HMGET, the cache marking with it.
            from .repository import tenant_suffix_allow_state

            active, timed = await tenant_suffix_allow_state(domain, suffix_hit.suffix, tenant_id=tenant_id)
            if not active:
                logger.debug("Suffix allow of %s skipped: wildcard base %s has ended", domain, suffix_hit.suffix)
                suffix_hit = None
            else:
                suffix_response = {"verdict": "allow", "score": 0.0, "reason": "suffix_allow"}
                if timed:
                    suffix_response["cacheable"] = False
        if suffix_hit is not None:
            metrics.total_requests.labels(method=method, endpoint="/classify").inc()
            metrics.verdict_counter.labels(verdict="allow_suffix").inc()
            clf._timing_mark(_timing, "allow_suffix")
            clf._timing_emit(_timing, "allow_suffix", url=url, mongo_background_scheduled=True)
            metrics.record_policy_hit("suffix_allow")
            background_tasks.add_task(
                clf.log_and_update_wildcard,
                url=url,
                edge=None,
                heavy=None,
                final=None,
                verdict="allow",
                ja3_hash=ja3_hash,
                user_id=user_id,
                client_ip=peer_ip,
                channel=channel,
                reason="suffix_allow",
                decided_by="suffix_allow",
                ai_used=False,
            )
            return PolicyDecision(
                outcome=PolicyOutcome.ALLOW,
                # A dedicated suffix: as before, for this request only when a parent's wildcard has an end time.
                response=suffix_response
                or await _with_timed_rule_flag(
                    {"verdict": "allow", "score": 0.0, "reason": "suffix_allow"},
                    domain=domain,
                    tenant_id=tenant_id,
                    kinds=("wildcard",),
                ),
                hit_type="suffix_allow",
            )

        override = None
        try:
            clf._timing_mark(_timing, "before_redis_get_override")
            if method != "CONNECT":
                override = redis_batch.override
            else:
                override = await clf.get_override(url, tenant_id=tenant_id)
            clf._timing_mark(_timing, "redis_get_override")
            if override is CIRCUIT_OPEN:
                clf._timing_emit(_timing, "redis_circuit_open_override", url=url, mongo_background_scheduled=False)
                metrics.record_policy_hit("redis_circuit_open")
                return PolicyDecision(
                    outcome=PolicyOutcome.ALLOW,
                    response=await _redis_circuit_open_response_for(identity),
                    hit_type="redis_circuit_open",
                )
        except Exception as e:
            metrics.redis_errors.inc()
            logger.warning("Redis override lookup failed for %s: %s", safe_url, e)
        if override:
            if override == "allow":
                metrics.total_requests.labels(method=method, endpoint="/classify").inc()
                metrics.verdict_counter.labels(verdict="allow_override").inc()
                background_tasks.add_task(
                    clf.log_and_update_wildcard,
                    url=url,
                    edge=0.0,
                    heavy=None,
                    final=0.0,
                    verdict="allow",
                    ja3_hash=ja3_hash,
                    user_id=user_id,
                    client_ip=peer_ip,
                    channel=channel,
                    reason="override",
                    decided_by="override",
                    ai_used=False,
                )
                clf._timing_emit(_timing, "allow_override", url=url, mongo_background_scheduled=True)
                metrics.record_policy_hit("override_allow")
                return PolicyDecision(
                    outcome=PolicyOutcome.ALLOW,
                    response=await _with_timed_rule_flag(
                        {
                            "verdict": "allow",
                            "score": 0.0,
                            "override": True,
                            "decided_by": "override",
                            "reason": "override",
                        },
                        domain=domain,
                        tenant_id=tenant_id,
                        kinds=("override",),
                    ),
                    hit_type="override_allow",
                )
            if override == "rbi":
                return await _rbi_decision(
                    clf=clf,
                    url=url,
                    method=method,
                    score=0.55,
                    reason="override_rbi",
                    hit_type="override_rbi",
                    background_tasks=background_tasks,
                    user_id=user_id,
                    peer_ip=peer_ip,
                    ja3_hash=ja3_hash,
                    channel=channel,
                    _timing=_timing,
                    tenant_id=tenant_id,
                    dry_run=dry_run,
                    metrics=metrics,
                )
            metrics.total_requests.labels(method=method, endpoint="/classify").inc()
            metrics.verdict_counter.labels(verdict="block_override").inc()
            background_tasks.add_task(
                clf.log_and_update_wildcard,
                url=url,
                edge=1.0,
                heavy=1.0,
                final=1.0,
                verdict="block",
                ja3_hash=ja3_hash,
                user_id=user_id,
                client_ip=peer_ip,
                channel=channel,
                reason="override",
                decided_by="override",
                ai_used=False,
            )
            clf._timing_emit(_timing, "block_override", url=url, mongo_background_scheduled=True)
            metrics.record_policy_hit("override_block")
            return PolicyDecision(
                outcome=PolicyOutcome.BLOCK,
                response=_block_response(
                    clf,
                    {
                        "verdict": "block",
                        "score": 1.0,
                        "override": True,
                        "decided_by": "override",
                        "reason": "override",
                    },
                    url=url,
                    identity=identity,
                    jwt_raw=classify_request.jwt_token,
                    dry_run=dry_run,
                ),
                hit_type="override_block",
            )

        return PolicyDecision(outcome=PolicyOutcome.UNKNOWN)

    @staticmethod
    async def evaluate_cache(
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
        dry_run: bool = False,
        metrics: _ClassifyMetrics | None = None,
    ) -> PolicyDecision:
        """Redis threat-feed cache; grey zone returns ``UNKNOWN`` for ML."""
        clf = _facade()
        tenant_id = (identity.tenant_id or "global").strip() or "global"
        channel = classify_request.channel
        metrics = metrics or _metrics_for(dry_run)
        cached_score = None
        try:
            clf._timing_mark(_timing, "before_redis_cache_get")
            cached_score = await clf._redis_call(
                database.redis_client.get,
                get_tenant_key(f"cache:{threat_feed_hash(url)}", tenant_id=tenant_id),
            )
            clf._timing_mark(_timing, "redis_cache_get")
            if cached_score is CIRCUIT_OPEN:
                clf._timing_emit(_timing, "redis_circuit_open_cache_get", url=url, mongo_background_scheduled=False)
                metrics.record_cache_hit("redis_circuit_open")
                return PolicyDecision(
                    outcome=PolicyOutcome.ALLOW,
                    response=await _redis_circuit_open_response_for(identity),
                    hit_type="redis_circuit_open",
                )
        except Exception as e:
            metrics.redis_errors.inc()
            logger.warning("Redis cache read failed for %s: %s", safe_url, e)
            return PolicyDecision(outcome=PolicyOutcome.UNKNOWN)

        if cached_score is None:
            return PolicyDecision(outcome=PolicyOutcome.UNKNOWN)

        current_gen = await get_policy_generation(tenant_id)
        score = parse_cached_score(cached_score, current_gen)
        if score is None:
            return PolicyDecision(outcome=PolicyOutcome.UNKNOWN)

        if score < config.EDGE_FETCH_BELOW:
            metrics.total_requests.labels(method=method, endpoint="/classify").inc()
            metrics.verdict_counter.labels(verdict="allow_cached").inc()
            background_tasks.add_task(
                clf.log_and_update_wildcard,
                url=url,
                edge=score,
                heavy=None,
                final=score,
                verdict="allow",
                ja3_hash=ja3_hash,
                user_id=user_id,
                client_ip=peer_ip,
                channel=channel,
                decided_by="ai",
                ai_used=True,
            )
            clf._timing_emit(_timing, "allow_cached", url=url, mongo_background_scheduled=True)
            metrics.record_cache_hit("cache_allow")
            return PolicyDecision(
                outcome=PolicyOutcome.ALLOW,
                response={"verdict": "allow", "score": score},
                hit_type="cache_allow",
            )
        if score >= config.EDGE_BLOCK_AT:
            metrics.total_requests.labels(method=method, endpoint="/classify").inc()
            shown = "warn" if config.AI_ONLY_ACTION == "warn" else "block"
            metrics.verdict_counter.labels(verdict=f"{shown}_cached").inc()
            background_tasks.add_task(
                clf.log_and_update_wildcard,
                url=url,
                edge=score,
                heavy=None,
                final=score,
                verdict=shown,
                ja3_hash=ja3_hash,
                user_id=user_id,
                client_ip=peer_ip,
                channel=channel,
                decided_by="ai",
                ai_used=True,
            )
            clf._timing_emit(_timing, "block_cached", url=url, mongo_background_scheduled=True)
            metrics.record_cache_hit("cache_block")
            # Only the ML path writes this cache, so a high cached score is AI-only (D14).
            if dry_run:
                response = _lean_dry_run_response(
                    {
                        "verdict": "warn" if config.AI_ONLY_ACTION == "warn" else "block",
                        "score": score,
                        "reason": "ai_suspicion" if config.AI_ONLY_ACTION == "warn" else "cached",
                        "decided_by": "ai",
                        "ai_used": True,
                    }
                )
                warned = response.get("verdict") == "warn"
                return PolicyDecision(
                    outcome=PolicyOutcome.WARN if warned else PolicyOutcome.BLOCK,
                    response=response,
                    hit_type="cache_warn" if warned else "cache_block",
                )
            response = warn_proceed.ai_only_verdict(
                {"verdict": "block", "score": score},
                url=url,
                identity=identity,
                jwt_raw=classify_request.jwt_token,
            )
            warned = response.get("verdict") == "warn"
            return PolicyDecision(
                outcome=PolicyOutcome.WARN if warned else PolicyOutcome.BLOCK,
                response=response,
                hit_type="cache_warn" if warned else "cache_block",
            )
        logger.info("[Cache] Grey zone score (%.2f) for %s — re-evaluating", score, safe_url)
        return PolicyDecision(outcome=PolicyOutcome.UNKNOWN)

    @staticmethod
    async def write_cache(
        *,
        url: str,
        safe_url: str,
        final_score: float,
        tenant_id: str,
        _timing: _ClassifyPhaseTimer | None,
        dry_run: bool = False,
    ) -> None:
        """Persist final score to Redis threat-feed cache (best-effort)."""
        if dry_run:
            return
        clf = _facade()
        try:
            tid = (tenant_id or "global").strip() or "global"
            generation = await get_policy_generation(tid)
            payload = format_cached_score(generation, final_score)
            clf._timing_mark(_timing, "before_redis_cache_setex")
            ttl = get_classify_cache_ttl_seconds()
            result = await clf._redis_call(
                database.redis_client.setex,
                get_tenant_key(f"cache:{threat_feed_hash(url)}", tenant_id=tid),
                ttl,
                payload,
            )
            if result is CIRCUIT_OPEN:
                logger.warning(
                    "Skipping Redis cache write for %s because Redis circuit breaker is OPEN",
                    safe_url,
                )
            clf._timing_mark(_timing, "redis_cache_setex")
        except Exception as e:
            swg_redis_errors_total.inc()
            logger.warning("Redis cache write failed for %s: %s", safe_url, e)
            clf._timing_mark(_timing, "redis_cache_setex_failed")
