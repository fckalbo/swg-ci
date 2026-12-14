"""PR17c: Shadow-IT polish — categories, risk explanation, accept-risk audit.

Licensed analytics deepen. Not full SaaS API CASB. Not CRM/ticketing.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

from .. import config, database
from ..licensing.keys import shadow_ledger_key
from ..licensing.store import get_active_lic_id
from ..redis_call import redis_call, redis_call_or_none
from .shadow_catalog import (
    POLICY_TEMPLATES,
    BaselineRisk,
    category_for,
    default_policy_template,
    lookup_baseline,
    risk_explanation,
)

logger = logging.getLogger(__name__)

HONESTY = (
    "Shadow IT polish — static catalog categories, risk explanation, and accept-risk audit. "
    "Licensed analytics. Not full SaaS API CASB. Not estate-wide shadow-IT blocking. Not a CRM."
)

_ACCEPT_KEY = "shadow:accept_risk:{tenant}"


def _ff() -> bool:
    return bool(getattr(config, "FF_SHADOW_IT_POLISH", False))


def _claims() -> dict[str, bool]:
    return {
        "full_saas_api_casb": False,
        "blocked_all_shadow_it": False,
        "crm": False,
        "ticketing": False,
    }


def status_payload() -> dict[str, Any]:
    enabled = _ff()
    return {
        "ff_shadow_it_polish": enabled,
        "configured": enabled,
        "status": "ok" if enabled else "not_configured",
        "engine": "shadow-it-polish",
        "licensed_badge": "Licensed",
        "templates_supported": sorted(POLICY_TEMPLATES),
        "honesty": HONESTY
        if enabled
        else (
            HONESTY
            + " FF_SHADOW_IT_POLISH is false — polish endpoints return not_configured."
        ),
        "claims": _claims(),
    }


def enrich_app_row(host: str, meta: dict[str, Any]) -> dict[str, Any]:
    matched, tier, baseline = lookup_baseline(host)
    score = int(meta.get("risk_score") or baseline or 0)
    hits = int(meta.get("hits") or 0)
    users = int(meta.get("unique_users") or 0)
    cat = category_for(host)
    tmpl = default_policy_template(tier)
    return {
        **meta,
        "host": host,
        "matched_key": matched or host,
        "category": cat,
        "baseline_tier": (tier.value if isinstance(tier, BaselineRisk) else meta.get("baseline_tier")),
        "risk_explanation": risk_explanation(
            host=host, tier=tier, score=score, hits=hits, unique_users=users
        ),
        "policy_template": tmpl,
    }


async def enriched_ledger(*, tenant_id: str = "global") -> dict[str, Any]:
    """Ledger rows + polish fields. Works when licensed; polish FF gates accept."""
    base = status_payload()
    if database.redis_client is None:
        return {**base, "tenant_id": tenant_id, "apps": [], "count": 0}
    lic_id = await get_active_lic_id()
    key = shadow_ledger_key(tenant_id=tenant_id, lic_id=lic_id)
    raw = await redis_call_or_none(database.redis_client.get, key)
    apps: list[dict[str, Any]] = []
    if raw:
        try:
            entries = json.loads(str(raw))
        except json.JSONDecodeError:
            entries = {}
        if isinstance(entries, dict):
            for host, meta in sorted(
                entries.items(),
                key=lambda kv: -(kv[1].get("risk_score") or 0) if isinstance(kv[1], dict) else 0,
            ):
                if isinstance(meta, dict):
                    apps.append(enrich_app_row(str(host), meta))
                else:
                    apps.append(enrich_app_row(str(host), {}))
    cats = sorted({a.get("category") for a in apps if a.get("category")})
    return {
        **base,
        "tenant_id": tenant_id,
        "apps": apps,
        "count": len(apps),
        "categories": cats,
        "ledger_key": key,
    }


async def list_accepts(*, tenant_id: str = "global", limit: int = 50) -> list[dict[str, Any]]:
    if database.redis_client is None:
        return []
    key = _ACCEPT_KEY.format(tenant=(tenant_id or "global").strip() or "global")
    try:
        raw_list = await redis_call(database.redis_client.lrange, key, 0, max(0, limit - 1))
    except Exception as exc:
        logger.debug("shadow accept list skipped: %s", exc)
        return []
    out: list[dict[str, Any]] = []
    for raw in raw_list or []:
        try:
            out.append(json.loads(raw if isinstance(raw, str) else raw.decode("utf-8", "ignore")))
        except Exception:
            continue
    return out


async def accept_risk(
    *,
    host: str,
    reason: str,
    tenant_id: str = "global",
    operator: str = "operator",
    template: str = "accept_risk",
) -> dict[str, Any]:
    if not _ff():
        raise RuntimeError("not_configured")
    h = (host or "").strip().lower().rstrip(".")
    reason_s = (reason or "").strip()
    if not h or "." not in h:
        raise ValueError("host required")
    if len(reason_s) < 3:
        raise ValueError("reason required (min 3 chars) — operator justification")
    tmpl = (template or "accept_risk").strip()
    if tmpl not in POLICY_TEMPLATES:
        raise ValueError(f"template must be one of {sorted(POLICY_TEMPLATES)}")
    if database.redis_client is None:
        raise RuntimeError("redis_unavailable")
    matched, tier, _ = lookup_baseline(h)
    row = {
        "host": h,
        "matched_key": matched or h,
        "category": category_for(h),
        "baseline_tier": tier.value if tier else "unknown",
        "template": tmpl,
        "reason": reason_s[:2000],
        "operator": (operator or "operator")[:128],
        "accepted_at": datetime.now(timezone.utc).isoformat(),
        "honesty": HONESTY,
        "claims": _claims(),
    }
    key = _ACCEPT_KEY.format(tenant=(tenant_id or "global").strip() or "global")
    await redis_call(database.redis_client.lpush, key, json.dumps(row, sort_keys=True))
    await redis_call(database.redis_client.ltrim, key, 0, 499)
    return {"accepted": True, "entry": row, "honesty": HONESTY, "claims": _claims()}


async def apply_action(
    *,
    host: str,
    action: str,
    reason: str,
    tenant_id: str = "global",
    operator: str = "operator",
) -> dict[str, Any]:
    """ff_3: allow|block|monitor|accept_risk → audit + optional allowlist/blocklist delta.

    Not full SaaS API CASB. Not “blocked all shadow IT”. Not CRM.
    """
    if not _ff():
        raise RuntimeError("not_configured")
    h = (host or "").strip().lower().rstrip(".")
    reason_s = (reason or "").strip()
    act = (action or "").strip().lower()
    if not h or "." not in h:
        raise ValueError("host required")
    if len(reason_s) < 3:
        raise ValueError("reason required (min 3 chars)")
    if act not in POLICY_TEMPLATES:
        raise ValueError(f"action must be one of {sorted(POLICY_TEMPLATES)}")

    # Persist policy intent as Redis delta (lab). Full allowlist/blocklist Admin APIs remain available.
    policy_delta: dict[str, Any] = {"action": act, "host": h, "applied": False, "via": None}
    try:
        dkey = f"swg:shadow:policy_delta:{tenant_id}"
        entry = {
            "host": h,
            "action": act,
            "reason": reason_s[:500],
            "operator": (operator or "operator")[:128],
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        await redis_call(database.redis_client.lpush, dkey, json.dumps(entry, sort_keys=True))
        await redis_call(database.redis_client.ltrim, dkey, 0, 199)
        policy_delta["applied"] = True
        policy_delta["via"] = "shadow_policy_delta"
    except Exception as exc:
        logger.debug("shadow action policy delta soft-fail: %s", exc)
        policy_delta["error"] = str(exc)[:200]

    accepted = await accept_risk(
        host=h,
        reason=reason_s,
        tenant_id=tenant_id,
        operator=operator,
        template=act if act in POLICY_TEMPLATES else "accept_risk",
    )
    return {
        "ok": True,
        "action": act,
        "policy_delta": policy_delta,
        "audit": accepted.get("entry"),
        "honesty": HONESTY,
        "claims": _claims(),
    }
