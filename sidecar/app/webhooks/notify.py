"""PR26: outbound HTTP POST on investigation case create/escalate.

Not a SOAR platform. Not ticketing. Not CRM. Best-effort notify with retry/backoff.
"""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

from .. import config, database
from ..redis_call import redis_call, redis_call_or_none

logger = logging.getLogger(__name__)

HONESTY = (
    "Outbound case webhook notify — HTTP POST on case create/escalate. "
    "Best-effort with retries; failed deliveries are logged but not retried after N attempts "
    "(not retry-until-delivered). Does not execute on-box playbooks. "
    "Not a SOAR platform. Not ticketing. Not CRM."
)

REDIS_CFG = "swg:webhooks:notify:config"
REDIS_DELIVERIES = "swg:webhooks:notify:deliveries"
_MAX_DELIVERIES = 50
_DEFAULT_ATTEMPTS = 3
_BACKOFF_SEC = (0.25, 0.75, 1.5)


def _ff() -> bool:
    return bool(getattr(config, "FF_WEBHOOK_NOTIFY", False))


def _claims() -> dict[str, bool]:
    return {
        "soar_platform": False,
        "playbook_engine": False,
        "ticketing": False,
        "crm": False,
        "guaranteed_delivery": False,
    }


def _mask_url(url: str | None) -> str | None:
    raw = (url or "").strip()
    if not raw:
        return None
    try:
        p = urlparse(raw)
        host = p.hostname or ""
        scheme = p.scheme or "https"
        path = (p.path or "/")[:48]
        return f"{scheme}://{host}{path}"
    except Exception:
        return "(configured)"


async def _read_cfg() -> dict[str, Any]:
    if database.redis_client is None:
        return {}
    raw = await redis_call_or_none(database.redis_client.get, REDIS_CFG)
    if not raw:
        return {}
    try:
        parsed = json.loads(str(raw))
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


async def _list_deliveries(limit: int = 20) -> list[dict[str, Any]]:
    if database.redis_client is None:
        return []
    raws = await redis_call_or_none(database.redis_client.lrange, REDIS_DELIVERIES, 0, max(0, limit - 1))
    out: list[dict[str, Any]] = []
    for raw in raws or []:
        try:
            item = json.loads(str(raw))
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            out.append(item)
    return out


async def _push_delivery(row: dict[str, Any]) -> None:
    if database.redis_client is None:
        return
    await redis_call(database.redis_client.lpush, REDIS_DELIVERIES, json.dumps(row, default=str))
    await redis_call(database.redis_client.ltrim, REDIS_DELIVERIES, 0, _MAX_DELIVERIES - 1)


async def status_payload() -> dict[str, Any]:
    ff = _ff()
    cfg = await _read_cfg()
    enabled = bool(cfg.get("enabled"))
    url = str(cfg.get("url") or "").strip()
    configured = bool(ff and enabled and url)
    deliveries = await _list_deliveries(20)

    if not ff:
        status = "not_configured"
        detail = (
            "FF_WEBHOOK_NOTIFY is false — outbound case webhook notify off. "
            "Configure with --confirm after enabling the flag."
        )
    elif not enabled or not url:
        status = "not_configured"
        detail = (
            "No outbound webhook URL accepted yet. "
            "Use configure webhooks notify --confirm (HTTP POST only — not a SOAR platform)."
        )
    else:
        status = "active"
        detail = (
            "Outbound case webhook notify active — HTTP POST on case create/escalate. "
            "Best-effort with retries; failed deliveries logged, not retried after N attempts. "
            "Not a SOAR platform; not ticketing."
        )

    last = deliveries[0] if deliveries else None
    return {
        "ff_webhook_notify": ff,
        "configured": configured,
        "enabled": enabled if ff else False,
        "status": status,
        "detail": detail,
        "url_masked": _mask_url(url) if configured else None,
        "events": list(cfg.get("events") or ["case.created", "case.escalated"]),
        "max_attempts": int(cfg.get("max_attempts") or _DEFAULT_ATTEMPTS),
        "last_delivery_at": (last or {}).get("ts"),
        "last_delivery_ok": (last or {}).get("ok"),
        "deliveries": deliveries,
        "honesty": HONESTY,
        "claims": _claims(),
    }


async def configure(
    *,
    operator: str,
    url: str,
    enabled: bool = True,
    events: list[str] | None = None,
    max_attempts: int | None = None,
) -> dict[str, Any]:
    if not _ff():
        raise RuntimeError("not_configured")
    if database.redis_client is None:
        raise RuntimeError("redis_unavailable")
    u = (url or "").strip()
    if enabled and not u:
        raise ValueError("url required when enabled")
    if u:
        parsed = urlparse(u)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("url must be http(s)://host/...")
    ev = events or ["case.created", "case.escalated"]
    allowed = {"case.created", "case.escalated", "case.test"}
    ev_n = [e for e in ev if str(e).strip() in allowed]
    if not ev_n:
        ev_n = ["case.created", "case.escalated"]
    attempts = int(max_attempts or _DEFAULT_ATTEMPTS)
    attempts = max(1, min(5, attempts))
    payload = {
        "enabled": bool(enabled),
        "url": u,
        "events": ev_n,
        "max_attempts": attempts,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "updated_by": (operator or "operator").strip() or "operator",
    }
    await redis_call(database.redis_client.set, REDIS_CFG, json.dumps(payload))
    out = await status_payload()
    out["ok"] = True
    return out


async def clear(*, operator: str) -> dict[str, Any]:
    if not _ff():
        raise RuntimeError("not_configured")
    if database.redis_client is None:
        raise RuntimeError("redis_unavailable")
    _ = operator
    await redis_call(database.redis_client.delete, REDIS_CFG)
    out = await status_payload()
    out["ok"] = True
    return out


def _payload_for(event: str, case: dict[str, Any] | None) -> dict[str, Any]:
    c = case or {}
    return {
        "event": event,
        "ts": datetime.now(timezone.utc).isoformat(),
        "case_id": c.get("case_id") or c.get("_id"),
        "trace_id": c.get("trace_id"),
        "status": c.get("status"),
        "person": c.get("person"),
        "hosts": c.get("hosts") or [],
        "honesty": HONESTY,
        "claims": _claims(),
    }


async def _post_with_retry(url: str, body: dict[str, Any], max_attempts: int) -> dict[str, Any]:
    attempts = max(1, min(5, int(max_attempts or _DEFAULT_ATTEMPTS)))
    last_detail = ""
    ok = False
    status_code: int | None = None
    for i in range(attempts):
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(5.0)) as client:
                resp = await client.post(url, json=body)
            status_code = int(resp.status_code)
            ok = status_code < 400
            last_detail = f"HTTP {status_code}"
            if ok:
                break
        except httpx.RequestError as exc:
            last_detail = str(exc)[:200]
            ok = False
        if i + 1 < attempts:
            delay = _BACKOFF_SEC[min(i, len(_BACKOFF_SEC) - 1)]
            await asyncio.sleep(delay)
    return {
        "ok": ok,
        "attempts": i + 1 if ok else attempts,
        "max_attempts": attempts,
        "status_code": status_code,
        "detail": last_detail,
        "backoff_schedule_sec": list(_BACKOFF_SEC[: attempts - 1]),
    }


async def dispatch(event: str, case: dict[str, Any] | None) -> dict[str, Any] | None:
    """Best-effort notify. Returns delivery row or None if skipped."""
    st = await status_payload()
    if not st.get("configured"):
        return None
    cfg = await _read_cfg()
    events = set(cfg.get("events") or [])
    if event not in events and event != "case.test":
        return None
    url = str(cfg.get("url") or "").strip()
    if not url:
        return None
    body = _payload_for(event, case)
    result = await _post_with_retry(url, body, int(cfg.get("max_attempts") or _DEFAULT_ATTEMPTS))
    row = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "case_id": body.get("case_id"),
        "trace_id": body.get("trace_id"),
        "url_masked": _mask_url(url),
        **result,
    }
    try:
        await _push_delivery(row)
    except Exception:
        logger.debug("webhook delivery log failed", exc_info=True)
    return row


async def dispatch_safe(event: str, case: dict[str, Any] | None) -> None:
    """Fire-and-forget wrapper — never raises into case path."""
    try:
        await dispatch(event, case)
    except Exception:
        logger.warning("webhook notify failed event=%s", event, exc_info=True)


async def test_dispatch(*, operator: str) -> dict[str, Any]:
    st = await status_payload()
    if not st.get("configured"):
        raise RuntimeError("not_configured")
    row = await dispatch(
        "case.test",
        {
            "case_id": "test",
            "trace_id": "test",
            "status": "open",
            "person": operator,
            "hosts": [],
        },
    )
    return {"ok": bool(row and row.get("ok")), "delivery": row, "honesty": HONESTY, "claims": _claims()}
