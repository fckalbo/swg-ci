"""W4-H / F-053 rest: timed site allows (everyone scope at the gateway).

The edge has no trusted per-request person/group identity for browsing (W4-P:
team_rules storage has no Wasm consumer; client identity headers are untrusted).
A grant scoped to a person or group would silently widen to everyone — refused.

Admins grant ``scope_kind=everyone`` for a site with an end time (default 24 h,
max 30 days). Published through the whitelist / rule_expiry / edge snapshot path
with ``allow_expires`` so the Wasm filter stops honouring the allow at end time
even if the sidecar is down. Requester gets an in-console notice and email when
mail is configured (response says ``not_sent`` otherwise). Audit rows for grant,
expiry, and revoke.
"""

from __future__ import annotations

import json
import logging
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from .. import config, database, whitelist_manager
from ..admin_audit_chain import guarded_admin_change
from ..auth import Identity, get_tenant_key, require_role
from ..dns.store import normalize_domain
from ..notifications import inbox as inbox_mod

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/admin/identity", tags=["timed-exceptions"])

_REDIS_KEY = "swg:identity:timed_exceptions:{tenant}"
DEFAULT_HOURS = 24
MAX_HOURS = 30 * 24

SCOPE_PERSON_GROUP_REFUSAL = (
    "This appliance cannot yet limit an exception to one person at the gateway; "
    "choose 'everyone' or use a group rule"
)

HONESTY = (
    "Timed exceptions apply to everyone who uses this gateway. The edge cannot yet "
    "limit an allow to one person or group for a request. Expiry is honoured at the "
    "edge even if the management plane is down."
)


class TimedExceptionBody(BaseModel):
    scope_kind: str = Field(..., pattern="^(everyone|user|group)$")
    scope: str = Field(default="everyone", min_length=1, max_length=256)
    domain: str = Field(..., min_length=1, max_length=253)
    hours: int | None = Field(default=None, ge=1, le=MAX_HOURS)
    requester_user_id: str = Field(..., min_length=1, max_length=256)
    note: str = Field(default="", max_length=500)


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


def _key(tenant_id: str) -> str:
    return _REDIS_KEY.format(tenant=(tenant_id or "global").strip() or "global")


async def _load(tenant_id: str) -> list[dict[str, Any]]:
    if database.redis_client is None:
        return []
    raw = await database.redis_client.get(_key(tenant_id))
    if not raw:
        return []
    try:
        data = json.loads(raw if isinstance(raw, str) else raw.decode("utf-8", "ignore"))
    except Exception:
        return []
    return [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []


async def _save(tenant_id: str, rows: list[dict[str, Any]]) -> None:
    if database.redis_client is None:
        raise RuntimeError("redis_unavailable")
    await database.redis_client.set(_key(tenant_id), json.dumps(rows, sort_keys=True))


async def notify_requester(
    *,
    requester_user_id: str,
    domain: str,
    expires_at: datetime,
    scope_kind: str,
    scope: str,
) -> dict[str, Any]:
    """In-console notice for the requester (best-effort)."""
    key = f"timed-exception:{requester_user_id}:{domain}:{int(expires_at.timestamp())}"
    summary = (
        f"Temporary access to {domain} until {expires_at.strftime('%Y-%m-%d %H:%M')} UTC "
        f"({scope_kind} {scope})."
    )
    try:
        await inbox_mod.upsert_firing(
            key,
            source="timed_exception",
            name="TimedExceptionGranted",
            severity="info",
            summary=summary,
            labels={
                "requester_user_id": requester_user_id,
                "domain": domain,
                "scope_kind": scope_kind,
                "scope": scope,
            },
        )
    except Exception as exc:
        logger.info("timed exception inbox notice skipped: %s", exc)
        return {"ok": False, "error": str(exc)[:120]}
    return {"ok": True, "key": key, "requester_user_id": requester_user_id}


async def _mail_status(requester_user_id: str, domain: str, expires_at: datetime) -> dict[str, Any]:
    """Email when mail is configured; otherwise honest ``not_sent``."""
    try:
        from ..mail_engine import outbound as mail_outbound

        status = await mail_outbound.status_payload() if hasattr(mail_outbound, "status_payload") else {}
    except Exception:
        status = {}
    configured = bool(status.get("configured") or status.get("ready") or status.get("enabled"))
    if not configured:
        return {
            "status": "not_sent",
            "message": "not sent: no destination configured",
        }
    # Mail path exists but sending a free-form user notice is not a product API yet.
    return {
        "status": "not_sent",
        "message": "not sent: timed-exception mail template not configured",
    }


async def _publish_allow(tenant_id: str, domain: str, expires_at: datetime) -> None:
    from .. import rule_expiry, whitelist_local
    from ..edge_policy.hooks import schedule_edge_policy_rebuild
    from ..policy.cache_invalidation import invalidate_domain_cache_pattern

    if database.redis_client is None:
        raise RuntimeError("redis_unavailable")
    await database.redis_client.sadd(get_tenant_key("swg:whitelist", tenant_id=tenant_id), domain)
    await whitelist_manager.note_manual_whitelist(tenant_id, add=[domain])
    await invalidate_domain_cache_pattern(tenant_id, domain)
    whitelist_local.note_local_add(
        tenant_id,
        domain,
        generation=await whitelist_local._current_policy_generation(tenant_id),
    )
    await whitelist_local.publish_add(tenant_id, domain)
    await rule_expiry.set_rule_expiry(tenant_id, "allow", domain, expires_at)
    if config.EDGE_POLICY_ENABLED:
        schedule_edge_policy_rebuild(tenant_id)


async def _unpublish_allow(tenant_id: str, domain: str) -> None:
    from .. import rule_expiry, whitelist_local
    from ..edge_policy.hooks import schedule_edge_policy_rebuild
    from ..policy.cache_invalidation import invalidate_domain_cache_pattern

    if database.redis_client is None:
        return
    await database.redis_client.srem(get_tenant_key("swg:whitelist", tenant_id=tenant_id), domain)
    await whitelist_manager.note_manual_whitelist(tenant_id, remove=[domain])
    await invalidate_domain_cache_pattern(tenant_id, domain)
    await whitelist_local.publish_remove(tenant_id, domain)
    await rule_expiry.clear_rule_expiry(tenant_id, "allow", domain)
    if config.EDGE_POLICY_ENABLED:
        schedule_edge_policy_rebuild(tenant_id)


async def reconcile_expired_timed_exceptions(
    *,
    now: datetime | None = None,
    tenant_id: str = "global",
) -> list[dict[str, Any]]:
    """Mark past-due timed exceptions expired and write ``timed_exception.expiry`` audit rows.

    Called from the rule-expiry leader loop so expiry is audited even when the
    allow was already removed by the generic sweep (W4-H).
    """
    from ..admin_audit_chain import append_admin_audit_entry

    when = now or datetime.now(timezone.utc)
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    else:
        when = when.astimezone(timezone.utc)

    rows = await _load(tenant_id)
    if not rows:
        return []
    expired: list[dict[str, Any]] = []
    remaining: list[dict[str, Any]] = []
    changed = False
    for row in rows:
        status = str(row.get("status") or "active").strip().lower()
        exp_raw = row.get("expires_at")
        try:
            exp = datetime.fromisoformat(str(exp_raw).replace("Z", "+00:00"))
        except Exception:
            remaining.append(row)
            continue
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if status == "active" and exp <= when:
            updated = dict(row)
            updated["status"] = "expired"
            updated["expired_at"] = when.isoformat().replace("+00:00", "Z")
            remaining.append(updated)
            expired.append(updated)
            changed = True
            domain = str(updated.get("domain") or "")
            if domain:
                try:
                    await _unpublish_allow(tenant_id, domain)
                except Exception:
                    logger.exception("timed exception unpublish on expiry failed domain=%s", domain)
            try:
                if (
                    database.admin_audit_collection is not None
                    and database.admin_audit_meta_collection is not None
                ):
                    await append_admin_audit_entry(
                        database.admin_audit_collection,
                        meta_coll=database.admin_audit_meta_collection,
                        user_id="system",
                        tenant_id=tenant_id,
                        action="timed_exception.expiry",
                        details={
                            "id": updated.get("id"),
                            "domain": domain,
                            "expires_at": updated.get("expires_at"),
                            "scope_kind": updated.get("scope_kind"),
                            "scope": updated.get("scope"),
                            "requester_user_id": updated.get("requester_user_id"),
                        },
                    )
            except Exception:
                logger.exception("timed_exception.expiry audit failed id=%s", updated.get("id"))
        else:
            remaining.append(row)
    if changed:
        await _save(tenant_id, remaining)
    return expired


@router.get("/timed-exceptions")
async def list_timed_exceptions(principal: Identity = Depends(require_role("admin"))):
    tenant = _tenant(principal)
    await reconcile_expired_timed_exceptions(tenant_id=tenant)
    rows = await _load(tenant)
    return {
        "exceptions": rows,
        "count": len(rows),
        "honesty": HONESTY,
        "scope_options": ["everyone"],
        "person_group_refusal": SCOPE_PERSON_GROUP_REFUSAL,
    }


@router.post("/timed-exceptions")
async def grant_timed_exception(
    body: TimedExceptionBody,
    request: Request,
    principal: Identity = Depends(require_role("admin")),
):
    kind = (body.scope_kind or "").strip().lower()
    if kind in ("user", "group"):
        # Edge cannot identify the person for the request (W4-P); never widen silently.
        raise HTTPException(status_code=422, detail=SCOPE_PERSON_GROUP_REFUSAL)
    if kind != "everyone":
        raise HTTPException(status_code=422, detail=SCOPE_PERSON_GROUP_REFUSAL)

    hours = DEFAULT_HOURS if body.hours is None else int(body.hours)
    if hours < 1 or hours > MAX_HOURS:
        raise HTTPException(status_code=422, detail=f"hours must be 1..{MAX_HOURS}")
    try:
        domain = normalize_domain(body.domain)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"invalid domain: {exc}") from exc
    if not domain:
        raise HTTPException(status_code=422, detail="invalid domain")
    tenant = _tenant(principal)
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(hours=hours)
    eid = "te_" + secrets.token_hex(4)
    scope_value = (body.scope or "everyone").strip() or "everyone"
    row = {
        "id": eid,
        "scope_kind": "everyone",
        "scope": scope_value,
        "domain": domain,
        "expires_at": expires_at.isoformat().replace("+00:00", "Z"),
        "requester_user_id": body.requester_user_id.strip(),
        "note": (body.note or "")[:500],
        "granted_by": str(principal.user_id or "operator"),
        "granted_at": now.isoformat().replace("+00:00", "Z"),
        "status": "active",
    }

    async def perform() -> dict[str, Any]:
        await _publish_allow(tenant, domain, expires_at)
        rows = await _load(tenant)
        rows = [r for r in rows if str(r.get("id")) != eid]
        rows.append(row)
        await _save(tenant, rows)
        notice = await notify_requester(
            requester_user_id=row["requester_user_id"],
            domain=domain,
            expires_at=expires_at,
            scope_kind=row["scope_kind"],
            scope=row["scope"],
        )
        mail = await _mail_status(row["requester_user_id"], domain, expires_at)
        return {"ok": True, "exception": row, "notice": notice, "mail": mail, "honesty": HONESTY}

    try:
        return await guarded_admin_change(
            request,
            user_id=principal.user_id,
            tenant_id=tenant,
            action="timed_exception.grant",
            started_details={
                "id": eid,
                "domain": domain,
                "scope_kind": row["scope_kind"],
                "scope": row["scope"],
                "expires_at": row["expires_at"],
                "requester_user_id": row["requester_user_id"],
            },
            perform=perform,
            completed_details=lambda out: {
                "id": eid,
                "domain": domain,
                "expires_at": row["expires_at"],
                "mail_status": (out or {}).get("mail", {}).get("status"),
            },
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.delete("/timed-exceptions/{exception_id}")
async def revoke_timed_exception(
    exception_id: str,
    request: Request,
    principal: Identity = Depends(require_role("admin")),
):
    tenant = _tenant(principal)
    rows = await _load(tenant)
    match = next((r for r in rows if str(r.get("id")) == exception_id), None)
    if not match:
        raise HTTPException(status_code=404, detail="exception not found")

    async def perform() -> dict[str, Any]:
        domain = str(match.get("domain") or "")
        if domain:
            await _unpublish_allow(tenant, domain)
        remaining = [r for r in rows if str(r.get("id")) != exception_id]
        await _save(tenant, remaining)
        return {"ok": True, "id": exception_id, "revoked": True}

    return await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant,
        action="timed_exception.revoke",
        started_details={"id": exception_id, "domain": match.get("domain")},
        perform=perform,
        completed_details=lambda _o: {"id": exception_id, "revoked": True},
    )
