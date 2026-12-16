"""Admin APIs for Pomerium private apps (ZTNA HTTP). R27-C: operator mode."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from .. import config
from ..auth import Identity, require_role
from . import pomerium_client, store
from ..modules import require_module
from .metrics import bump_auth

router = APIRouter(prefix="/api/v1", tags=["ztna-m2"], dependencies=[require_module("ztna")])


class UpsertAppBody(BaseModel):
    app_id: str = Field(..., max_length=64)
    name: str = Field(default="", max_length=128)
    from_url: str = Field(..., max_length=512)
    to_url: str = Field(..., max_length=512)
    allowed_domains: list[str] = Field(default_factory=list)
    # A0 write authority: allowed_users is grant-derived compile cache — reject client writes.
    allowed_users: list[str] | None = Field(default=None)
    enabled: bool = True


class AuthEventBody(BaseModel):
    """Lab/operator correlator seed for ZTNA grant/deny (optional One-story join)."""

    result: str = Field(default="grant", max_length=16)
    app_id: str | None = Field(default=None, max_length=64)
    person: str | None = Field(default=None, max_length=256)
    device_id: str | None = Field(default=None, max_length=128)
    summary: str | None = Field(default=None, max_length=512)


class ZtnaModeBody(BaseModel):
    """R27-C: operator toggle — enforcing | off."""

    mode: str = Field(..., min_length=2, max_length=32)


def _sites_honesty() -> dict[str, Any]:
    """ff_6 addendum: 1 local site; 0 remote (real multi-site → road_28)."""
    return {
        "local_sites": 1,
        "remote_sites": 0,
        "remote_status": "not_configured",
        "detail": (
            "1 local site; 0 remote configured. "
            "Real multi-site picture is road_28 — not many offices on this lab box."
        ),
    }


def _honesty_disabled(*, op_mode: str = "off") -> dict[str, Any]:
    return {
        "configured": False,
        "engine": "pomerium",
        "status": "not_configured",
        "ff_ztna_enabled": bool(config.FF_ZTNA_ENABLED),
        "operator_mode": op_mode,
        "honesty": (
            "Private apps (Pomerium) not_configured — FF off and operator mode off. "
            "Use configure ztna mode enforcing --confirm. "
            "HTTP-only; Headscale mesh later. Does not open the whole office network. "
            "Not production ZTNA. Windows agent unchanged."
        ),
        "apps": [],
        "pomerium_up": False,
        "headscale": False,
        "sites": _sites_honesty(),
        "claims": {
            "whole_office_network": False,
            "headscale": False,
            "wireguard": False,
            "production_ztna": False,
            "agent_change": False,
        },
    }


@router.get("/ztna/status")
@router.get("/access/private-apps/status")
async def ztna_status(principal: Identity = Depends(require_role("auditor"))):
    _ = principal
    op_mode = await store.get_operator_mode()
    if not await store.ztna_active():
        body = _honesty_disabled(op_mode=op_mode)
        # ACCESS vocabulary: never map process status to enforced when module/operator off.
        body["access_status"] = "not_available"
        body["access_enforced"] = False
        body["access_reasons"] = ["module_or_operator_off"]
        return body
    up = await pomerium_client.ping_pomerium()
    tenant = (principal.tenant_id or "global").strip() or "global"
    apps = await store.list_apps(tenant_id=tenant, limit=50)
    status_s = "ok" if up else "degraded"
    from ..access.compile import access_enforced_predicate

    pred = await access_enforced_predicate(tenant=tenant)
    sync_held = await _sync_held_active()  # True | False | None (unread → unknown)
    drift = int(getattr(config, "DIRECTORY_DRIFT_CHECK_SECONDS", 900) or 900)
    honesty = (
        "Pomerium HTTP identity-aware proxy — one internal HTTP app via Keycloak OIDC. "
        "HTTP-only; Headscale mesh later. Does not open the whole office network. "
        "Lab TLS is self-signed on DATA:8445 — not production ZTNA. Windows agent unchanged. "
        "ACCESS enforced only when compile, ACL, and health sensors all pass — "
        "status=ok alone is not enforced."
        if up
        else (
            "Pomerium is unavailable — private app access is not enforced. "
            "/ready stays independent of this sensor. HTTP-only; Headscale later."
        )
    )
    return {
        "configured": True,
        "engine": "pomerium",
        "status": status_s,
        "ff_ztna_enabled": bool(config.FF_ZTNA_ENABLED),
        "operator_mode": op_mode,
        "honesty": honesty,
        "pomerium_up": up,
        "authenticate_url": (config.POMERIUM_AUTHENTICATE_URL or "").strip() or None,
        "apps_count": len(apps),
        "headscale": False,
        "sites": _sites_honesty(),
        # ACCESS console words — bind UI to these, never to status=ok alone.
        "access_status": pred.get("access_status") or "reporting_only",
        "access_enforced": bool(pred.get("enforced")),
        "access_reasons": list(pred.get("reasons") or []),
        "half_status": pred.get("half_status"),
        # A3 revoke bound — sync is not a ceiling while sync_held is true.
        # sync_held None = unread/unknown: UI must not claim a sync ceiling.
        "revoke_bound_seconds": {
            "sync": drift,
            "sync_held": sync_held,
            "session": 3600,
            "reload": None,
        },
        "claims": {
            "whole_office_network": False,
            "headscale": False,
            "wireguard": False,
            "production_ztna": False,
            "agent_change": False,
        },
    }


@router.put("/ztna/mode")
async def ztna_set_mode(
    body: ZtnaModeBody,
    principal: Identity = Depends(require_role("admin")),
):
    """R27-C: operator DNS-style toggle for Pomerium private apps (enforcing|off)."""
    _ = principal
    try:
        mode = await store.set_operator_mode(body.mode)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    active = await store.ztna_active()
    return {
        "ok": True,
        "operator_mode": mode,
        "configured": active,
        "ff_ztna_enabled": bool(config.FF_ZTNA_ENABLED),
        "honesty": (
            "Operator ZTNA mode set. HTTP-only; Headscale mesh later. "
            "Does not open the whole office network. Not production ZTNA."
        ),
        "claims": {
            "whole_office_network": False,
            "headscale": False,
            "wireguard": False,
            "production_ztna": False,
            "agent_change": False,
        },
        "sites": _sites_honesty(),
    }


@router.get("/ztna/apps")
@router.get("/access/private-apps")
async def list_private_apps(
    principal: Identity = Depends(require_role("auditor")),
    limit: int = Query(50, ge=1, le=200),
):
    if not await store.ztna_active():
        body = _honesty_disabled(op_mode=await store.get_operator_mode())
        return {"items": [], "count": 0, **body}
    tenant = (principal.tenant_id or "global").strip() or "global"
    docs = await store.list_apps(tenant_id=tenant, limit=limit)
    items = [store.serialize_app(d) for d in docs]
    return {
        "items": items,
        "count": len(items),
        "ff_ztna_enabled": bool(config.FF_ZTNA_ENABLED),
        "operator_mode": await store.get_operator_mode(),
        "engine": "pomerium",
        "headscale": False,
        "sites": _sites_honesty(),
    }


async def _sync_held_active() -> bool | None:
    """A3 sync_held from admin-inbox evt:identity.sync_held.

    Returns True/False when the inbox row was read; None when the source could
    not be read (UI must say "not known", never invent sync_held=false).
    """
    try:
        from ..notifications import inbox

        coll = inbox._coll()  # noqa: SLF001 — same collection upsert_firing writes
        if coll is None:
            return None
        doc = await coll.find_one({"_id": "evt:identity.sync_held"}, {"state": 1})
        if not doc:
            return False
        return doc.get("state") in (inbox.OPEN, inbox.ACKED)
    except Exception:
        return None


async def _audit_ztna(action: str, principal: Identity, details: dict[str, Any]) -> None:
    from .. import database as db
    from ..admin_audit_chain import append_admin_audit_entry

    if db.admin_audit_collection is None or db.admin_audit_meta_collection is None:
        return
    try:
        await append_admin_audit_entry(
            db.admin_audit_collection,
            meta_coll=db.admin_audit_meta_collection,
            user_id=principal.user_id or "admin",
            tenant_id=(principal.tenant_id or "global").strip() or "global",
            action=action,
            details=details,
        )
    except Exception:
        pass


@router.post("/ztna/apps")
async def upsert_private_app(
    body: UpsertAppBody,
    principal: Identity = Depends(require_role("admin")),
):
    if not await store.ztna_active():
        raise HTTPException(status_code=503, detail="ztna_disabled")
    if body.allowed_users is not None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="allowed_users is derived from grants — use /api/v1/access/grants",
        )
    # A2: refuse broad domain ACL on private apps.
    if any(str(d).strip() for d in (body.allowed_domains or [])):
        await _audit_ztna(
            "ztna.domain_acl.refused",
            principal,
            {"app_id": body.app_id, "domains": list(body.allowed_domains or [])},
        )
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="domain_acl_forbidden",
        )
    tenant = (principal.tenant_id or "global").strip() or "global"
    existing = await store.get_app(body.app_id, tenant_id=tenant)
    try:
        doc = await store.upsert_app(
            app_id=body.app_id,
            name=body.name or body.app_id,
            from_url=body.from_url,
            to_url=body.to_url,
            tenant_id=tenant,
            allowed_domains=[],
            allowed_users=list((existing or {}).get("allowed_users") or []),
            enabled=body.enabled,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if doc is None:
        raise HTTPException(status_code=503, detail="mongo_unavailable")
    try:
        from ..access.compile import compile_tenant

        await compile_tenant(tenant, dry_run=False)
    except Exception as exc:
        # Hard-fail: never soft-succeed via raw render after a failed apply.
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="ztna_apply_failed",
        ) from exc
    await _audit_ztna("ztna.app.upsert", principal, {"app_id": body.app_id})
    return {"ok": True, "app": store.serialize_app(doc)}


@router.delete("/ztna/apps/{app_id}")
async def delete_private_app(
    app_id: str,
    principal: Identity = Depends(require_role("admin")),
):
    if not await store.ztna_active():
        raise HTTPException(status_code=503, detail="ztna_disabled")
    tenant = (principal.tenant_id or "global").strip() or "global"
    deleted = await store.delete_app(app_id, tenant_id=tenant)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="app_not_found")
    try:
        from ..access.compile import compile_tenant

        await compile_tenant(tenant, dry_run=False)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="ztna_apply_failed",
        ) from exc
    await _audit_ztna("ztna.app.delete", principal, {"app_id": app_id})
    return {"ok": True, "deleted": app_id}


@router.post("/ztna/apps/seed-demo")
async def seed_demo_app(principal: Identity = Depends(require_role("admin"))):
    """Ensure lab timesheets→whoami route exists; create demo grant + compile (A0 path)."""
    if not await store.ztna_active():
        raise HTTPException(status_code=503, detail="ztna_disabled")
    tenant = (principal.tenant_id or "global").strip() or "global"
    doc = await store.ensure_demo_app(tenant_id=tenant)
    if doc is None:
        raise HTTPException(status_code=503, detail="mongo_unavailable")
    try:
        from ..access import store as access_store
        from ..access.compile import compile_tenant

        local = await access_store.upsert_local_group(
            tenant,
            name="demo-allow",
            description="Lab seed group for timesheets demo",
            members_users=["demo@ai-swg.local"],
            group_id="lg_demo_allow",
            actor=principal.user_id or "seed",
        )
        await access_store.upsert_grant(
            tenant,
            group_ref={"kind": "local", "id": local.group_id},
            system_ref={"kind": "private_app", "id": str(doc.get("app_id") or "timesheets")},
            system_name=str(doc.get("name") or "timesheets"),
            grant_id="gr_demo_timesheets",
            actor=principal.user_id or "seed",
            notes="seed-demo grant path",
        )
        compiled = await compile_tenant(tenant, dry_run=False)
        return {
            "ok": True,
            "app": store.serialize_app(doc),
            "grant_id": "gr_demo_timesheets",
            "compile": compiled,
            "honesty": "Seed uses access_grants + compile — allowed_users is derived.",
        }
    except Exception as exc:
        # Hard-fail: do not soft-succeed with a domain-open raw render.
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="ztna_seed_failed",
        ) from exc


@router.post("/ztna/events")
async def emit_ztna_event(
    body: AuthEventBody,
    principal: Identity = Depends(require_role("admin")),
):
    """Optional correlator join — ZTNA grant/deny into investigation_cases."""
    if not await store.ztna_active():
        raise HTTPException(status_code=503, detail="ztna_disabled")
    result = (body.result or "grant").strip().lower()
    if result not in ("grant", "deny"):
        raise HTTPException(status_code=422, detail="result must be grant|deny")
    bump_auth(result)
    tid = None
    if config.FF_CORRELATOR_ENABLED:
        from ..correlation import events

        tenant = (principal.tenant_id or "global").strip() or "global"
        tid = await events.emit_event(
            kind=f"ztna.{result}",
            tenant_id=tenant,
            person=body.person,
            device_id=body.device_id,
            summary=body.summary or f"ztna {result} {body.app_id or ''}".strip(),
            source_type="seed",
            extra={"app_id": body.app_id} if body.app_id else None,
        )
    return {"ok": True, "result": result, "trace_id": tid}
