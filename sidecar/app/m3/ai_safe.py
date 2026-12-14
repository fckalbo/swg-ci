"""PR17 / PR17b: CASB AI-safe overlay for gen-AI hosts (ChatGPT/Copilot/…).

allow_view / block_upload style only — never claims full SaaS API CASB.
When FF_CASB_AI_SAFE is off: detect/log (monitor) only; status=not_configured.
PR17b: proxy-log usage counts (no content inspection) + per-host policy templates.
RBI for these hosts stays on DLP_SAAS_RBI_HOSTS / Goblin hop (unchanged).
"""

from __future__ import annotations

import json
import logging
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

from .. import config, database
from ..redis_call import redis_call
from .metrics import bump_casb

logger = logging.getLogger(__name__)

_UPLOAD_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
POLICY_TEMPLATES = frozenset({"allow_view", "block_upload", "block_download", "monitor"})
_POLICY_REDIS_KEY = "casb:ai_safe:host_policy:{tenant}"
_USAGE_SEED_REDIS_KEY = "casb:ai_safe:usage_seed:{tenant}"

_HONESTY_CORE = (
    "CASB AI-safe — allow_view / block_upload for gen-AI hosts only. "
    "Not content inspection. Not full SaaS API CASB. Does not claim safe ChatGPT. "
    "Does not replace laptop AV/EDR. "
    "Goblin hop RBI is the safety net when SaaS RBI hosts are configured."
)


def is_ai_safe_host(host: str) -> bool:
    hosts = getattr(config, "CASB_AI_SAFE_HOSTS", None) or frozenset()
    if not hosts or not host:
        return False
    d = host.strip().lower().rstrip(".")
    if d in hosts:
        return True
    return any(d.endswith("." + h) for h in hosts)


def _normalize_host(host: str) -> str:
    return (host or "").strip().lower().rstrip(".")


def _policy_key(tenant_id: str) -> str:
    t = (tenant_id or "global").strip() or "global"
    return _POLICY_REDIS_KEY.format(tenant=t)


def _usage_seed_key(tenant_id: str) -> str:
    t = (tenant_id or "global").strip() or "global"
    return _USAGE_SEED_REDIS_KEY.format(tenant=t)


def _host_from_url(url: str) -> str:
    try:
        return urlparse(url).netloc.split(":")[0].lower()
    except Exception:
        return ""


async def list_host_policies(*, tenant_id: str = "global") -> dict[str, Any]:
    """Return per-host templates from Redis (empty if unavailable)."""
    if database.redis_client is None:
        return {}
    try:
        raw = await redis_call(database.redis_client.get, _policy_key(tenant_id))
    except Exception as exc:
        logger.debug("ai_safe policy get skipped: %s", exc)
        return {}
    if not raw:
        return {}
    try:
        data = json.loads(raw if isinstance(raw, str) else raw.decode("utf-8", "ignore"))
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    out: dict[str, Any] = {}
    for host, meta in data.items():
        h = _normalize_host(str(host))
        if not h or not is_ai_safe_host(h):
            continue
        if isinstance(meta, str):
            tmpl = meta.strip()
            meta_d: dict[str, Any] = {"template": tmpl}
        elif isinstance(meta, dict):
            meta_d = dict(meta)
            tmpl = str(meta_d.get("template") or "").strip()
        else:
            continue
        if tmpl not in POLICY_TEMPLATES:
            continue
        meta_d["template"] = tmpl
        out[h] = meta_d
    return out


async def set_host_policy(
    *,
    host: str,
    template: str,
    tenant_id: str = "global",
    updated_by: str = "operator",
) -> dict[str, Any]:
    """Upsert one per-host policy template. Requires Redis."""
    h = _normalize_host(host)
    tmpl = (template or "").strip()
    if not h or not is_ai_safe_host(h):
        raise ValueError("host must be a configured gen-AI CASB_AI_SAFE_HOSTS entry")
    if tmpl not in POLICY_TEMPLATES:
        raise ValueError(f"template must be one of {sorted(POLICY_TEMPLATES)}")
    if database.redis_client is None:
        raise RuntimeError("redis_unavailable")
    policies = await list_host_policies(tenant_id=tenant_id)
    policies[h] = {
        "template": tmpl,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "updated_by": (updated_by or "operator")[:128],
    }
    await redis_call(
        database.redis_client.set,
        _policy_key(tenant_id),
        json.dumps(policies, sort_keys=True),
    )
    return {
        "host": h,
        "template": tmpl,
        "policies": policies,
        "honesty": _HONESTY_CORE,
        "claims": _claims(),
    }


def _claims() -> dict[str, bool]:
    return {
        "content_inspection": False,
        "full_saas_api_casb": False,
        "safe_chatgpt": False,
        "replaces_av_edr": False,
    }


def _template_for_host(host: str, policies: dict[str, Any] | None) -> str | None:
    if not policies:
        return None
    meta = policies.get(_normalize_host(host))
    if not meta:
        return None
    if isinstance(meta, dict):
        t = str(meta.get("template") or "").strip()
        return t if t in POLICY_TEMPLATES else None
    return None


def decide_ai_safe(
    *,
    host: str,
    path: str = "/",
    method: str = "GET",
    policies: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return AI-safe decision. Always includes honesty (not full SaaS API CASB)."""
    h = _normalize_host(host)
    p = (path or "").strip() or "/"
    m = (method or "GET").strip().upper() or "GET"
    honesty = _HONESTY_CORE
    tmpl = _template_for_host(h, policies)

    if not is_ai_safe_host(h):
        return {
            "ai_host": False,
            "action": "allow",
            "matched": False,
            "mode": "n/a",
            "host": h,
            "path": p,
            "method": m,
            "template": None,
            "ff_casb_ai_safe": bool(config.FF_CASB_AI_SAFE),
            "honesty": honesty,
            "claims": _claims(),
        }

    # Per-host monitor template wins even when FF on
    if tmpl == "monitor" or not config.FF_CASB_AI_SAFE:
        bump_casb("monitor")
        return {
            "ai_host": True,
            "action": "monitor",
            "matched": True,
            "mode": "detect_only",
            "host": h,
            "path": p,
            "method": m,
            "template": tmpl or "monitor",
            "ff_casb_ai_safe": bool(config.FF_CASB_AI_SAFE),
            "honesty": (
                honesty
                + (
                    " Per-host template=monitor — detect/log only."
                    if tmpl == "monitor"
                    else " FF_CASB_AI_SAFE is false — detect/log only (no enforce)."
                )
            ),
            "claims": _claims(),
        }

    # Enforce via template (default allow_view)
    effective = tmpl or "allow_view"
    if effective == "block_upload":
        action = "block_upload"
    elif m in _UPLOAD_METHODS or "/backend-api/" in p or p.endswith("/upload"):
        action = "block_upload"
    else:
        action = "allow_view"
    bump_casb(action)
    return {
        "ai_host": True,
        "action": action,
        "matched": True,
        "mode": "enforce",
        "host": h,
        "path": p,
        "method": m,
        "template": effective,
        "ff_casb_ai_safe": True,
        "rbi_hint": "Reuse DLP_SAAS_RBI_HOSTS / Goblin hop for isolated browse when listed.",
        "honesty": honesty,
        "claims": _claims(),
    }


async def decide_ai_safe_async(
    *,
    host: str,
    path: str = "/",
    method: str = "GET",
    tenant_id: str = "global",
) -> dict[str, Any]:
    policies = await list_host_policies(tenant_id=tenant_id)
    return decide_ai_safe(host=host, path=path, method=method, policies=policies)


def status_payload() -> dict[str, Any]:
    """Sync status (FF + hosts). Prefer status_payload_async for usage/policies."""
    enabled = bool(config.FF_CASB_AI_SAFE)
    return {
        "ff_casb_ai_safe": enabled,
        "configured": enabled,
        "status": "ok" if enabled else "not_configured",
        "engine": "casb-ai-safe",
        "hosts": sorted(config.CASB_AI_SAFE_HOSTS),
        "licensed_badge": "Licensed",
        "templates_supported": sorted(POLICY_TEMPLATES),
        "claims": _claims(),
        "honesty": (
            _HONESTY_CORE + " Enforce mode on (FF_CASB_AI_SAFE=true)."
            if enabled
            else (
                _HONESTY_CORE
                + " FF_CASB_AI_SAFE is false — gen-AI hosts are detect/log only (monitor)."
            )
        ),
    }


async def usage_from_proxy_logs(
    *,
    tenant_id: str = "global",
    hours: int = 24,
) -> dict[str, Any]:
    """Aggregate AI-host hits from Mongo classify/proxy logs — no content inspection.

    Counts host × user_id only. Never reads request bodies or prompts.
    """
    window_h = max(1, min(int(hours or 24), 168))
    since = datetime.now(timezone.utc) - timedelta(hours=window_h)
    by_host: dict[str, Counter[str]] = defaultdict(Counter)
    source = "proxy_logs"
    seed_note = None

    if database.mongo_collection is not None:
        query: dict[str, Any] = {"timestamp": {"$gte": since}}
        # tenant_id optional — lab rows may omit
        try:
            cursor = database.mongo_collection.find(
                query, {"url": 1, "user_id": 1, "host": 1}
            )
            async for doc in cursor:
                host = _normalize_host(str(doc.get("host") or "")) or _host_from_url(
                    str(doc.get("url") or "")
                )
                if not host or not is_ai_safe_host(host):
                    continue
                uid = str(doc.get("user_id") or "anonymous")[:128]
                by_host[host][uid] += 1
        except Exception as exc:
            logger.debug("ai_safe usage mongo scan skipped: %s", exc)

    if not by_host and database.redis_client is not None:
        try:
            raw = await redis_call(database.redis_client.get, _usage_seed_key(tenant_id))
            if raw:
                data = json.loads(raw if isinstance(raw, str) else raw.decode("utf-8", "ignore"))
                for row in data.get("hosts") or []:
                    h = _normalize_host(str(row.get("host") or ""))
                    if not h or not is_ai_safe_host(h):
                        continue
                    for u in row.get("users") or []:
                        uid = str(u.get("user_id") or "anonymous")[:128]
                        hits = int(u.get("hits") or 0)
                        if hits > 0:
                            by_host[h][uid] += hits
                source = "seed"
                seed_note = "Lab seed — not live proxy traffic"
        except Exception as exc:
            logger.debug("ai_safe usage seed skipped: %s", exc)

    hosts_out: list[dict[str, Any]] = []
    for host, users in sorted(by_host.items()):
        user_rows = [
            {"user_id": uid, "hits": hits}
            for uid, hits in sorted(users.items(), key=lambda x: (-x[1], x[0]))
        ]
        hosts_out.append(
            {
                "host": host,
                "hits": int(sum(users.values())),
                "unique_users": len(users),
                "users": user_rows,
            }
        )

    return {
        "window_hours": window_h,
        "source": source,
        "source_type": source,
        "seed_note": seed_note,
        "hosts": hosts_out,
        "count": len(hosts_out),
        "content_inspection": False,
        "honesty": (
            "Usage from proxy/classify logs (host + user_id counts only). "
            "Not content inspection. Not prompt/response capture. "
            + _HONESTY_CORE
        ),
        "claims": _claims(),
    }


async def seed_usage(
    *,
    tenant_id: str = "global",
    updated_by: str = "operator",
) -> dict[str, Any]:
    """Lab/operator seed for verify when Mongo has no AI traffic yet."""
    if database.redis_client is None:
        raise RuntimeError("redis_unavailable")
    payload = {
        "seeded_at": datetime.now(timezone.utc).isoformat(),
        "seeded_by": (updated_by or "operator")[:128],
        "hosts": [
            {
                "host": "chatgpt.com",
                "users": [
                    {"user_id": "lab.alice", "hits": 3},
                    {"user_id": "lab.bob", "hits": 1},
                ],
            },
            {
                "host": "copilot.microsoft.com",
                "users": [{"user_id": "lab.alice", "hits": 2}],
            },
        ],
    }
    await redis_call(
        database.redis_client.set,
        _usage_seed_key(tenant_id),
        json.dumps(payload, sort_keys=True),
    )
    usage = await usage_from_proxy_logs(tenant_id=tenant_id, hours=24)
    return {
        "seeded": True,
        "usage": usage,
        "honesty": _HONESTY_CORE + " Seed is lab-only (source_type=seed).",
        "claims": _claims(),
    }


async def usage_trend(
    *,
    tenant_id: str = "global",
    days: int = 7,
) -> dict[str, Any]:
    """PR31: 7d host hit trend from proxy logs — no content inspection.

    Per-group attribution only when user_id looks like a directory group
    (contains '/' or starts with 'group:'); otherwise group_status=not_configured.
    """
    days_n = max(1, min(int(days or 7), 30))
    since = datetime.now(timezone.utc) - timedelta(days=days_n)
    by_day: dict[str, Counter[str]] = defaultdict(Counter)
    groups: dict[str, Counter[str]] = defaultdict(Counter)
    group_status = "not_configured"

    if database.mongo_collection is not None:
        try:
            cursor = database.mongo_collection.find(
                {"timestamp": {"$gte": since}},
                {"url": 1, "user_id": 1, "host": 1, "timestamp": 1},
            )
            async for doc in cursor:
                host = _normalize_host(str(doc.get("host") or "")) or _host_from_url(
                    str(doc.get("url") or "")
                )
                if not host or not is_ai_safe_host(host):
                    continue
                ts = doc.get("timestamp")
                if isinstance(ts, datetime):
                    day = ts.astimezone(timezone.utc).strftime("%Y-%m-%d")
                else:
                    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
                by_day[day][host] += 1
                uid = str(doc.get("user_id") or "").strip()
                if uid and ("/" in uid or uid.lower().startswith("group:")):
                    groups[uid][host] += 1
                    group_status = "populated"
        except Exception as exc:
            logger.debug("ai_safe trend mongo skipped: %s", exc)

    if not by_day:
        # Derive coarse trend from seed usage (lab)
        usage = await usage_from_proxy_logs(tenant_id=tenant_id, hours=24)
        if usage.get("hosts"):
            today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            for row in usage["hosts"]:
                by_day[today][row["host"]] += int(row.get("hits") or 0)
            group_status = "not_configured"

    series = [
        {
            "day": day,
            "hits": int(sum(hosts.values())),
            "hosts": dict(hosts),
        }
        for day, hosts in sorted(by_day.items())
    ]
    group_rows: list[dict[str, Any]] = []
    if group_status == "populated":
        for gid, hosts in sorted(groups.items()):
            group_rows.append(
                {
                    "group_id": gid,
                    "hits": int(sum(hosts.values())),
                    "hosts": dict(hosts),
                }
            )
    else:
        group_rows = []

    templates = sorted(POLICY_TEMPLATES | {"allow_view", "block_upload", "monitor"})
    return {
        "days": days_n,
        "series": series,
        "groups": group_rows,
        "group_status": group_status,
        "templates": templates,
        "content_inspection": False,
        "honesty": (
            "7d usage trend from proxy/classify logs (host counts only). "
            "Per-group rows only when identity resolves a group. "
            + _HONESTY_CORE
        ),
        "claims": _claims(),
    }


async def status_payload_async(*, tenant_id: str = "global", hours: int = 24) -> dict[str, Any]:
    base = status_payload()
    policies = await list_host_policies(tenant_id=tenant_id)
    usage = await usage_from_proxy_logs(tenant_id=tenant_id, hours=hours)
    trend = await usage_trend(tenant_id=tenant_id, days=7)
    base["policies"] = policies
    base["policy_count"] = len(policies)
    base["usage"] = {
        "window_hours": usage["window_hours"],
        "source": usage["source"],
        "source_type": usage["source_type"],
        "count": usage["count"],
        "hosts": usage["hosts"],
    }
    base["trend"] = {
        "days": trend["days"],
        "series": trend["series"],
        "groups": trend["groups"],
        "group_status": trend["group_status"],
        "templates": trend["templates"],
    }
    base["honesty"] = (
        base["honesty"]
        + " Usage metrics are proxy-side observability only (no content inspection)."
        + " Not safe ChatGPT. Goblin hop RBI is the safety net."
    )
    return base
