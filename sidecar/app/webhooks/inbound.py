"""BG-6: inbound SOAR ack webhook + case action stubs (notify | false-alarm).

Not a SOAR platform. Not playbook. Not ticketing. Not CRM.
PR26 outbound notify-only behavior is unchanged.
"""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone
from typing import Any

from .. import config, database
from ..audit_chain import write_audit_entry
from ..redis_call import redis_call, redis_call_or_none

HONESTY = (
    "Inbound SOAR ack stub + case action stubs (notify | false-alarm). "
    "Token-auth webhook captures a reference only. "
    "Not a SOAR platform. Not a playbook engine. Not ticketing. Not CRM. "
    "No on-box Shuffle/TheHive. PR26 outbound notify remains separate."
)

CLAIMS = {
    "soar_platform": False,
    "playbook": False,
    "playbook_engine": False,
    "ticketing": False,
    "crm": False,
    "block_ioc": False,
}

REDIS_CFG = "swg:webhooks:inbound:config"
REDIS_ACKS = "swg:webhooks:inbound:acks"
_MAX_ACKS = 50

ALLOWED_ACTIONS = frozenset({"notify", "false-alarm"})


def _ff() -> bool:
    return bool(getattr(config, "FF_SOAR_INBOUND", False))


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


async def _push_ack(row: dict[str, Any]) -> None:
    if database.redis_client is None:
        return
    await redis_call(database.redis_client.lpush, REDIS_ACKS, json.dumps(row, default=str))
    await redis_call(database.redis_client.ltrim, REDIS_ACKS, 0, _MAX_ACKS - 1)


async def _list_acks(limit: int = 20) -> list[dict[str, Any]]:
    if database.redis_client is None:
        return []
    raws = await redis_call_or_none(database.redis_client.lrange, REDIS_ACKS, 0, max(0, limit - 1))
    out: list[dict[str, Any]] = []
    for raw in raws or []:
        try:
            item = json.loads(str(raw))
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            out.append(item)
    return out


def _token_ok(provided: str | None, cfg: dict[str, Any]) -> bool:
    expected = (
        str(cfg.get("token") or "").strip()
        or str(getattr(config, "SOAR_INBOUND_TOKEN", "") or "").strip()
    )
    got = (provided or "").strip()
    if not expected or not got:
        return False
    return secrets.compare_digest(expected, got)


async def status_payload() -> dict[str, Any]:
    ff = _ff()
    cfg = await _read_cfg()
    enabled = bool(cfg.get("enabled"))
    has_token = bool(str(cfg.get("token") or getattr(config, "SOAR_INBOUND_TOKEN", "") or "").strip())
    configured = bool(ff and enabled and has_token)
    acks = await _list_acks(10)

    if not ff:
        status = "not_configured"
        detail = (
            "FF_SOAR_INBOUND is false — inbound SOAR stub off. "
            "Community default = disabled (not a SOAR platform)."
        )
    elif not enabled or not has_token:
        status = "not_configured"
        detail = (
            "Inbound not accepted yet. "
            "Use configure webhooks inbound accept --confirm."
        )
    else:
        status = "active"
        detail = (
            "Inbound ack webhook active — reference capture only. "
            "Case actions limited to notify | false-alarm."
        )

    return {
        "inbound": {
            "status": status,
            "configured": configured,
            "ff_soar_inbound": ff,
            "enabled": enabled,
            "token_configured": has_token,
            "acks_recent": acks,
            "last_ack_at": (acks[0].get("at") if acks else None),
            "allowed_actions": sorted(ALLOWED_ACTIONS),
            "honesty": HONESTY,
            "claims": dict(CLAIMS),
            "detail": detail,
            "path": "/api/v1/integrations/soar/inbound",
        },
        "honesty": HONESTY,
        "claims": dict(CLAIMS),
    }


async def accept_inbound(
    *,
    operator: str,
    token: str | None = None,
    enabled: bool = True,
) -> dict[str, Any]:
    if not _ff():
        raise RuntimeError("not_configured")
    if database.redis_client is None:
        raise RuntimeError("redis_unavailable")
    tok = (token or "").strip() or secrets.token_urlsafe(24)
    row = {
        "enabled": bool(enabled),
        "token": tok,
        "operator": (operator or "operator")[:128],
        "at": datetime.now(timezone.utc).isoformat(),
    }
    await redis_call(database.redis_client.set, REDIS_CFG, json.dumps(row))
    payload = await status_payload()
    # Return token once on accept (operator must store it).
    payload["token_once"] = tok
    return payload


async def clear_inbound(*, operator: str) -> dict[str, Any]:
    _ = operator
    if database.redis_client is not None:
        await redis_call(database.redis_client.delete, REDIS_CFG)
    return await status_payload()


async def handle_inbound_ack(
    *,
    token: str | None,
    reference: str | None,
    case_id: str | None = None,
    note: str | None = None,
) -> dict[str, Any]:
    if not _ff():
        raise RuntimeError("not_configured")
    cfg = await _read_cfg()
    if not cfg.get("enabled") or not _token_ok(token, cfg):
        raise PermissionError("unauthorized")
    ref = (reference or "").strip() or secrets.token_hex(8)
    row = {
        "reference": ref[:256],
        "case_id": (case_id or "")[:128] or None,
        "note": (note or "")[:512] or None,
        "at": datetime.now(timezone.utc).isoformat(),
        "ack": True,
    }
    await _push_ack(row)
    return {
        "ok": True,
        "ack": True,
        "reference": row["reference"],
        "honesty": HONESTY,
        "claims": dict(CLAIMS),
        "hint": "Inbound ack captured — not a playbook; not ticketing.",
    }


async def case_action(
    *,
    case_id: str,
    action: str,
    operator: str,
    reason: str,
    tenant_id: str = "global",
) -> dict[str, Any]:
    """Bounded case actions: notify | false-alarm only."""
    if not _ff():
        raise RuntimeError("not_configured")
    act = (action or "").strip().lower()
    if act not in ALLOWED_ACTIONS:
        raise ValueError("action_not_allowed")
    reason_s = (reason or "").strip()
    if not reason_s:
        raise ValueError("reason_required")

    from ..correlation import store

    doc = await store.get_case(case_id, tenant_id=tenant_id)
    if doc is None:
        raise LookupError("case_not_found")

    if act == "false-alarm":
        coll = database.investigation_cases_collection
        if coll is None:
            raise RuntimeError("mongo_unavailable")
        from datetime import UTC, datetime as dt

        await coll.update_one(
            {"_id": doc["_id"]},
            {
                "$set": {
                    "status": "false_positive",
                    "updated_at": dt.now(UTC),
                    "false_alarm_reason": reason_s[:512],
                    "false_alarm_by": (operator or "operator")[:128],
                }
            },
        )

    coll = database.admin_audit_collection
    meta = database.admin_audit_meta_collection
    if coll is not None and meta is not None:
        await write_audit_entry(
            coll,
            meta,
            {
                "user_id": operator or "operator",
                "tenant_id": tenant_id,
                "action": f"cases.action.{act.replace('-', '_')}",
                "details": {
                    "case_id": case_id,
                    "action": act,
                    "reason": reason_s[:512],
                },
            },
        )

    # notify: best-effort reuse outbound webhook if configured (never fails the stub)
    if act == "notify":
        try:
            from . import notify as webhook_notify

            fresh = await store.get_case(case_id, tenant_id=tenant_id)
            await webhook_notify.dispatch_safe(
                "case.action.notify",
                store.serialize_case(fresh) if fresh else {"case_id": case_id},
            )
        except Exception:
            pass

    fresh = await store.get_case(case_id, tenant_id=tenant_id)
    return {
        "ok": True,
        "action": act,
        "case": store.serialize_case(fresh) if fresh else None,
        "honesty": HONESTY,
        "claims": dict(CLAIMS),
        "audit": True,
        "hint": "Case action stub recorded — not a playbook; not ticketing.",
    }
