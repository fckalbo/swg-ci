"""Admin APIs for Access Control hub (groups, grants, compile, can)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from ..auth import Identity, require_role
from ..directory_sync import service as dir_service
from ..ztna import store as ztna_store
from . import compile as compile_mod
from . import store
from .models import FORBIDDEN_COLLECTIONS

router = APIRouter(prefix="/api/v1/access", tags=["access-control"])


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


async def _refuse_grant_if_domain_acl(tenant: str, system_ref: dict[str, str]) -> None:
    """A2: refuse grants to private apps that still carry a broad domain ACL."""
    kind = str((system_ref or {}).get("kind") or "").strip()
    app_id = str((system_ref or {}).get("id") or "").strip()
    if kind != "private_app" or not app_id:
        return
    app = await ztna_store.get_app(app_id, tenant_id=tenant)
    if not app:
        return
    domains = [d for d in (app.get("allowed_domains") or []) if str(d).strip()]
    if domains:
        raise ValueError("clear_domain_acl_first")


class LocalGroupBody(BaseModel):
    name: str = Field(..., max_length=128)
    description: str = Field(default="", max_length=512)
    members_users: list[str] = Field(default_factory=list)
    member_group_refs: list[dict[str, str]] = Field(default_factory=list)
    group_id: str | None = Field(default=None, max_length=64)


class GrantBody(BaseModel):
    group_ref: dict[str, str]
    system_ref: dict[str, str]
    system_name: str = Field(default="", max_length=128)
    effect: str = Field(default="allow", max_length=16)
    enabled: bool = True
    source: str = Field(default="admin", max_length=32)
    valid_until: str | None = Field(default=None, max_length=64)
    notes: str = Field(default="", max_length=1024)
    grant_id: str | None = Field(default=None, max_length=64)


class EvaluateBody(BaseModel):
    groups: list[dict[str, str]] = Field(default_factory=list)
    systems: list[dict[str, str]] = Field(default_factory=list)


class CompileOverlayBody(BaseModel):
    """Optional dry-run overlay — preview unsaved draft without writing grants."""

    upserts: list[GrantBody] = Field(default_factory=list)
    revoke_grant_ids: list[str] = Field(default_factory=list)


class CompileBody(BaseModel):
    overlay: CompileOverlayBody | None = None


class BatchGrantsBody(BaseModel):
    """Single-request revoke-then-upsert with one trailing compile."""

    revokes: list[str] = Field(default_factory=list, description="grant_ids to delete first")
    grants: list[GrantBody] = Field(default_factory=list)


@router.get("/groups")
async def list_groups_catalog(principal: Identity = Depends(require_role("auditor"))):
    """AD mirrors (RO) + local Amastan groups (+ optional Keycloak realm groups)."""
    tid = _tenant(principal)
    ad = await dir_service.list_directory_groups(tid, limit=500)
    local = [g.to_dict() for g in await store.list_local_groups(tid)]
    from .. import config
    from .keycloak_groups import keycloak_groups_enabled, list_keycloak_groups

    kc: list[dict[str, Any]] = []
    if keycloak_groups_enabled():
        kc = await list_keycloak_groups(limit=200)
    return {
        "ad_groups": ad,
        "local_groups": local,
        "keycloak_groups": kc,
        "count_ad": len(ad),
        "count_local": len(local),
        "count_keycloak": len(kc),
        "flags": {
            "ff_access_enforce_valid_until": bool(config.FF_ACCESS_ENFORCE_VALID_UNTIL),
            "ff_access_group_recurse": bool(config.FF_ACCESS_GROUP_RECURSE),
            "ff_access_keycloak_groups": bool(config.FF_ACCESS_KEYCLOAK_GROUPS),
        },
        "honesty": (
            "AD groups are read-only mirrors from Identity directory sync. "
            "Local groups are Amastan-only and never written back to Active Directory. "
            "Keycloak groups (A1) are optional realm groups — not a second AD bind."
        ),
    }


@router.post("/groups")
async def upsert_local_group(
    body: LocalGroupBody,
    principal: Identity = Depends(require_role("admin")),
):
    tid = _tenant(principal)
    try:
        doc = await store.upsert_local_group(
            tid,
            name=body.name,
            description=body.description,
            members_users=body.members_users,
            member_group_refs=body.member_group_refs,
            group_id=body.group_id,
            actor=principal.user_id or "",
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    await compile_mod.compile_tenant(tid, dry_run=False)
    return {"ok": True, "group": doc.to_dict()}


@router.delete("/groups/{group_id}")
async def delete_local_group(
    group_id: str,
    principal: Identity = Depends(require_role("admin")),
):
    tid = _tenant(principal)
    ok = await store.delete_local_group(tid, group_id)
    if not ok:
        raise HTTPException(status_code=404, detail="group_not_found")
    await compile_mod.compile_tenant(tid, dry_run=False)
    return {"ok": True, "deleted": group_id}


@router.get("/systems")
async def list_systems(principal: Identity = Depends(require_role("auditor"))):
    """Read-through catalogs — never duplicated into access_systems."""
    tid = _tenant(principal)
    apps = await ztna_store.list_apps(tenant_id=tid, limit=200)
    inside = [
        {
            "kind": "private_app",
            "id": a.get("app_id"),
            "name": a.get("name") or a.get("app_id"),
            "from_url": a.get("from_url"),
            "to_url": a.get("to_url"),
            "allowed_domains": a.get("allowed_domains") or [],
            "allowed_users_derived": a.get("allowed_users") or [],
        }
        for a in apps
    ]
    outside: list[dict[str, Any]] = []
    from .. import config, database

    if database.casb_rules_collection is not None:
        cur = database.casb_rules_collection.find({"tenant_id": tid}).limit(200)
        async for doc in cur:
            outside.append(
                {
                    "kind": "casb_app",
                    "id": doc.get("rule_id") or doc.get("host"),
                    "name": doc.get("name") or doc.get("host") or doc.get("rule_id"),
                    "host": doc.get("host"),
                    "ff_casb_enabled": bool(config.FF_CASB_ENABLED),
                }
            )
    return {
        "inside": inside,
        "outside": outside,
        "forbidden_collections": sorted(FORBIDDEN_COLLECTIONS),
        "honesty": (
            "Systems are read-through from ztna_apps and CASB-lite — not a second catalog. "
            "Inside = Pomerium HTTP-only; Outside = CASB-lite (not full SaaS API CASB)."
        ),
    }


@router.get("/grants")
async def list_grants(principal: Identity = Depends(require_role("auditor"))):
    tid = _tenant(principal)
    items = [g.to_dict() for g in await store.list_grants(tid)]
    return {"items": items, "count": len(items)}


@router.post("/grants")
async def upsert_grant(
    body: GrantBody,
    principal: Identity = Depends(require_role("admin")),
):
    tid = _tenant(principal)
    try:
        await _refuse_grant_if_domain_acl(tid, body.system_ref)
        grant = await store.upsert_grant(
            tid,
            group_ref=body.group_ref,
            system_ref=body.system_ref,
            system_name=body.system_name,
            effect=body.effect,
            enabled=body.enabled,
            source=body.source,
            valid_until=body.valid_until,
            notes=body.notes,
            grant_id=body.grant_id,
            actor=principal.user_id or "",
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    compiled = await compile_mod.compile_tenant(tid, dry_run=False)
    return {"ok": True, "grant": grant.to_dict(), "compile": compiled}


@router.delete("/grants/{grant_id}")
async def delete_grant(
    grant_id: str,
    principal: Identity = Depends(require_role("admin")),
):
    tid = _tenant(principal)
    ok = await store.delete_grant(tid, grant_id)
    if not ok:
        raise HTTPException(status_code=404, detail="grant_not_found")
    compiled = await compile_mod.compile_tenant(tid, dry_run=False)
    return {"ok": True, "deleted": grant_id, "compile": compiled}


@router.post("/grants/batch")
async def batch_grants(
    body: BatchGrantsBody,
    principal: Identity = Depends(require_role("admin")),
):
    """Revokes first, then upserts, then one compile.

    Prefers a Mongo multi-doc transaction (all-or-nothing). Falls back to
    sequential stop-on-first when transactions are unavailable.
    """
    tid = _tenant(principal)
    try:
        for g in body.grants or []:
            await _refuse_grant_if_domain_acl(tid, g.system_ref)
        result = await store.apply_grant_batch(
            tid,
            revokes=list(body.revokes or []),
            grants=[g.model_dump() for g in (body.grants or [])],
            actor=principal.user_id or "",
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    applied = result.get("applied") or []
    failed = result.get("failed")
    status_label = str(result.get("status") or "ok")
    compiled = None
    # Compile only when writes landed (ok / partial). Aborted txn → no compile.
    if applied and status_label in ("ok", "partial"):
        compiled = await compile_mod.compile_tenant(tid, dry_run=False)

    return {
        "ok": failed is None,
        "status": status_label,
        "applied": applied,
        "failed": failed,
        "transactional": bool(result.get("transactional")),
        "transaction_error": result.get("transaction_error"),
        "compile": compiled,
    }


@router.post("/compile")
async def compile_now(
    body: CompileBody | None = None,
    principal: Identity = Depends(require_role("admin")),
    dry_run: bool = Query(False),
):
    tid = _tenant(principal)
    overlay = None
    if body and body.overlay is not None:
        if not dry_run:
            raise HTTPException(status_code=422, detail="overlay_requires_dry_run")
        overlay = {
            "upserts": [g.model_dump() for g in body.overlay.upserts],
            "revoke_grant_ids": list(body.overlay.revoke_grant_ids or []),
        }
    try:
        return await compile_mod.compile_tenant(tid, dry_run=dry_run, overlay=overlay)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/compile-status")
async def compile_status(principal: Identity = Depends(require_role("auditor"))):
    tid = _tenant(principal)
    status_doc = await store.load_compile_status(tid)
    from .. import config

    return {
        **status_doc,
        "half_status": {
            "pomerium": await compile_mod.async_half_pomerium(),
            "casb": await compile_mod.async_half_casb(),
        },
        "flags": {
            "ff_access_enforce_valid_until": bool(config.FF_ACCESS_ENFORCE_VALID_UNTIL),
            "ff_access_group_recurse": bool(config.FF_ACCESS_GROUP_RECURSE),
            "ff_access_keycloak_groups": bool(config.FF_ACCESS_KEYCLOAK_GROUPS),
            "access_valid_until_max_days": int(getattr(config, "ACCESS_VALID_UNTIL_MAX_DAYS", 30) or 30),
        },
    }


@router.get("/can")
async def can_access(
    principal: Identity = Depends(require_role("auditor")),
    user: str = Query(...),
    system: str = Query(...),
    system_kind: str = Query("private_app"),
):
    tid = _tenant(principal)
    return await compile_mod.can_access(tid, user=user, system=system, system_kind=system_kind)


@router.post("/evaluate")
async def evaluate(
    body: EvaluateBody,
    principal: Identity = Depends(require_role("auditor")),
):
    tid = _tenant(principal)
    return await compile_mod.evaluate_matrix(tid, group_ids=body.groups, systems=body.systems)


@router.get("/entitlements")
async def entitlements_bundle(principal: Identity = Depends(require_role("auditor"))):
    """Matrix-oriented bundle for Admin UI."""
    from .principal import attribution_pct
    from .compile import run_casb_access_canary

    tid = _tenant(principal)
    groups = await list_groups_catalog(principal)
    systems = await list_systems(principal)
    grants = await list_grants(principal)
    status_doc = await compile_status(principal)
    attrib = await attribution_pct(tenant_id=tid)
    canary = await run_casb_access_canary(tenant=tid)
    return {
        "groups": groups,
        "systems": systems,
        "grants": grants,
        "compile_status": status_doc,
        "attribution": attrib,
        "casb_access_canary": canary,
        "honesty": (
            "Directory sync lives in Identity. Access Control maps groups to inside (ZTNA) "
            "and outside (CASB-lite) systems. Not ADUC; not DC microseg; not whole-office VPN."
        ),
    }
