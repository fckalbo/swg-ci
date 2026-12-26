"""Admin/facade APIs for M3 OPA / CASB / packs / audit bundle / fleet."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

import importlib

from .. import config
from ..auth import Identity, require_role
from ..modules import require_module

# import_module bypasses partially-initialized package __init__ (routes←__init__).
# Relative to __package__ so it resolves as app.m3 (container) and sidecar.app.m3 (pytest/CI).
ai_safe = importlib.import_module(f"{__package__}.ai_safe")
audit_bundle = importlib.import_module(f"{__package__}.audit_bundle")
casb_mode = importlib.import_module(f"{__package__}.casb_mode")
casb = importlib.import_module(f"{__package__}.casb")
opa_client = importlib.import_module(f"{__package__}.opa_client")
packs = importlib.import_module(f"{__package__}.packs")
rego_preview = importlib.import_module(f"{__package__}.rego_preview")

router = APIRouter(prefix="/api/v1", tags=["m3-policy"])

# Cloud-app admin routes need the casb module (409 module_off when off). POST /policy/casb
# stays open: Envoy Lua (r28_casb_download.lua) calls it on the data path.
_CASB = [require_module("casb")]


class CasbDecideBody(BaseModel):
    host: str = Field(..., max_length=253)
    path: str = Field(default="/", max_length=2048)
    method: str = Field(default="GET", max_length=16)
    user: str | None = Field(default=None, max_length=256)
    # R28-C: response-hook path passes Content-Disposition for block_download
    content_disposition: str | None = Field(default=None, max_length=512)


class CasbAppRuleBody(BaseModel):
    """R28-C: per-host app rule allow_view|block_download|block_upload|monitor."""

    host: str = Field(..., max_length=253)
    action: str = Field(..., max_length=32)
    path_prefix: str = Field(default="", max_length=512)
    rule_id: str | None = Field(default=None, max_length=128)


class RegoPreviewBody(BaseModel):
    """R28-D: readable rule form → Rego preview."""

    subject: str = Field(default="group", max_length=64)
    subject_value: str = Field(default="finance", max_length=128)
    host: str = Field(default="salesforce.com", max_length=253)
    method: str = Field(default="GET", max_length=16)
    action: str = Field(default="allow", max_length=32)
    path_prefix: str = Field(default="", max_length=512)
    apply: bool = False
    confirm: bool = False


class OpaEvaluateBody(BaseModel):
    host: str | None = Field(default=None, max_length=253)
    user: str | None = Field(default=None, max_length=256)
    group: str | None = Field(default=None, max_length=256)
    method: str | None = Field(default="GET", max_length=16)
    device: str | None = Field(default=None, max_length=128)
    extra: dict[str, Any] = Field(default_factory=dict)


class ImportPackBody(BaseModel):
    yaml: str = Field(default="", max_length=512_000)
    dry_run: bool = False
    # Named sector pack (edu|bank|gov|*-hardened|lab-demo) — yaml may be empty when set
    pack: str | None = Field(default=None, max_length=64)
    # R28-A: required when delta includes removes_existing_rule
    confirm_removes: bool = False


class AuditBundleBody(BaseModel):
    from_ts: float | None = None
    to_ts: float | None = None


def _casb_honesty_off() -> dict[str, Any]:
    return {
        "configured": False,
        "engine": "casb-lite",
        "status": "not_configured",
        "ff_casb_enabled": False,
        "honesty": (
            "CASB-lite is not enabled — FF_CASB_ENABLED is false. "
            "Not a full SaaS API CASB control plane."
        ),
    }


def _opa_honesty_off() -> dict[str, Any]:
    return {
        "configured": False,
        "engine": "opa",
        "status": "not_configured",
        "ff_opa_enabled": False,
        "honesty": (
            "OPA readable rules are not enabled — FF_OPA_ENABLED is false. "
            "OPA :8181 is never published on the LAN."
        ),
        "opa_up": False,
    }


class AiSafePolicyBody(BaseModel):
    """PR17b: per-host template allow_view | block_upload | monitor."""

    host: str = Field(..., max_length=253)
    template: str = Field(..., max_length=32)


@router.get("/security/casb/access-mode", dependencies=_CASB)
async def casb_access_mode_get(principal: Identity = Depends(require_role("auditor"))):
    """P6: this tenant's CASB access mode (monitor = log would-deny, enforce = deny)."""
    tenant = (principal.tenant_id or "global").strip() or "global"
    return await casb_mode.get_setting(tenant)


class CasbModeBody(BaseModel):
    mode: str = Field(..., pattern="^(monitor|enforce)$")


@router.put("/security/casb/access-mode", dependencies=_CASB)
async def casb_access_mode_put(body: CasbModeBody, principal: Identity = Depends(require_role("superadmin"))):
    """Switch this tenant between monitor and enforce. Audited; takes effect within 30 s."""
    tenant = (principal.tenant_id or "global").strip() or "global"
    user = str(getattr(principal, "user_id", "") or "superadmin")
    try:
        out = await casb_mode.set_mode(tenant, body.mode, actor=user)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    try:
        from .. import database
        from ..admin_audit_chain import append_admin_audit_entry

        if database.admin_audit_collection is not None and database.admin_audit_meta_collection is not None:
            await append_admin_audit_entry(
                database.admin_audit_collection, meta_coll=database.admin_audit_meta_collection,
                user_id=user, tenant_id=tenant, action="casb.access_mode_set", details={"mode": body.mode},
            )
    except Exception:
        pass
    return out


@router.get("/security/casb/status", dependencies=_CASB)
async def casb_status(principal: Identity = Depends(require_role("auditor"))):
    tenant = (principal.tenant_id or "global").strip() or "global"
    ai = await ai_safe.status_payload_async(tenant_id=tenant)
    if not config.FF_CASB_ENABLED:
        out = _casb_honesty_off()
        out["ai_safe"] = ai
        return out
    from ..access.compile import async_half_casb, run_casb_access_canary

    rules = await casb.list_rules(tenant_id=tenant, limit=50)
    canary = await run_casb_access_canary(tenant=tenant)
    half = await async_half_casb(tenant=tenant)
    return {
        "configured": True,
        "engine": "casb-lite",
        "status": "ok",
        "ff_casb_enabled": True,
        "ff_casb_access_enforce": bool(config.FF_CASB_ACCESS_ENFORCE),
        "casb_access_mode": await casb_mode.tenant_mode(tenant),
        "half_status": half,
        "access_canary": canary,
        "rules_count": len(rules),
        "ai_safe": ai,
        "honesty": casb.HONESTY,
        "claims": {
            "full_saas_api_casb": False,
            "vendor_api": False,
            "content_inspection": False,
        },
        "actions_supported": sorted(casb.CASB_ACTIONS),
    }


@router.get("/security/casb/ai-safe", dependencies=_CASB)
async def casb_ai_safe_status(principal: Identity = Depends(require_role("auditor"))):
    """PR17/PR17b Licensed AI-safe status + usage + per-host templates."""
    tenant = (principal.tenant_id or "global").strip() or "global"
    return await ai_safe.status_payload_async(tenant_id=tenant)


@router.get("/security/casb/ai-safe/usage", dependencies=_CASB)
async def casb_ai_safe_usage(
    principal: Identity = Depends(require_role("auditor")),
    hours: int = Query(24, ge=1, le=168),
):
    """PR17b: proxy-log usage counts (host × user) — no content inspection."""
    tenant = (principal.tenant_id or "global").strip() or "global"
    return await ai_safe.usage_from_proxy_logs(tenant_id=tenant, hours=hours)


@router.get("/security/casb/ai-safe/policies", dependencies=_CASB)
async def casb_ai_safe_policies(principal: Identity = Depends(require_role("auditor"))):
    tenant = (principal.tenant_id or "global").strip() or "global"
    policies = await ai_safe.list_host_policies(tenant_id=tenant)
    return {
        "policies": policies,
        "count": len(policies),
        "templates_supported": sorted(ai_safe.POLICY_TEMPLATES),
        "honesty": ai_safe.status_payload().get("honesty"),
        "claims": ai_safe.status_payload().get("claims"),
    }


@router.post("/policy/casb/ai-safe", dependencies=_CASB)
async def casb_ai_safe_decide(
    body: CasbDecideBody,
    principal: Identity = Depends(require_role("auditor")),
):
    """Decide AI-safe action for a host — works even when FF_CASB_ENABLED is false."""
    tenant = (principal.tenant_id or "global").strip() or "global"
    return await ai_safe.decide_ai_safe_async(
        host=body.host, path=body.path, method=body.method, tenant_id=tenant
    )


@router.put("/policy/casb/ai-safe/policy", dependencies=_CASB)
async def casb_ai_safe_set_policy(
    body: AiSafePolicyBody,
    principal: Identity = Depends(require_role("admin")),
):
    """PR17b: set per-host allow_view | block_upload | monitor template."""
    tenant = (principal.tenant_id or "global").strip() or "global"
    try:
        return await ai_safe.set_host_policy(
            host=body.host,
            template=body.template,
            tenant_id=tenant,
            updated_by=str(getattr(principal, "user_id", None) or "operator"),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/policy/casb/ai-safe/seed-usage", dependencies=_CASB)
async def casb_ai_safe_seed_usage(principal: Identity = Depends(require_role("admin"))):
    """PR17b lab seed — usage source_type=seed when Mongo has no AI hits."""
    tenant = (principal.tenant_id or "global").strip() or "global"
    try:
        return await ai_safe.seed_usage(
            tenant_id=tenant,
            updated_by=str(getattr(principal, "user_id", None) or "operator"),
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/security/casb/rules", dependencies=_CASB)
async def casb_list_rules(
    principal: Identity = Depends(require_role("auditor")),
    limit: int = Query(50, ge=1, le=200),
):
    if not config.FF_CASB_ENABLED:
        return {"items": [], "count": 0, **_casb_honesty_off()}
    tenant = (principal.tenant_id or "global").strip() or "global"
    docs = await casb.list_rules(tenant_id=tenant, limit=limit)
    items = [casb.serialize_rule(d) for d in docs]
    return {"items": items, "count": len(items), "ff_casb_enabled": True}


@router.post("/policy/casb")
async def casb_decide(
    body: CasbDecideBody,
    principal: Identity = Depends(require_role("auditor")),
):
    """Facade decide — Wasm/Admin never talk to an external CASB."""
    if not config.FF_CASB_ENABLED:
        raise HTTPException(status_code=503, detail="casb_disabled")
    tenant = (principal.tenant_id or "global").strip() or "global"
    return await casb.decide(
        host=body.host,
        path=body.path,
        method=body.method,
        user=body.user,
        tenant_id=tenant,
        content_disposition=body.content_disposition,
    )


@router.put("/policy/casb/app-rule", dependencies=_CASB)
async def casb_upsert_app_rule(
    body: CasbAppRuleBody,
    principal: Identity = Depends(require_role("admin")),
):
    """R28-C: upsert allow_view|block_download|block_upload|monitor per host."""
    if not config.FF_CASB_ENABLED:
        raise HTTPException(status_code=503, detail="casb_disabled")
    tenant = (principal.tenant_id or "global").strip() or "global"
    host = (body.host or "").strip().lower().rstrip(".")
    action = (body.action or "").strip().lower()
    if action not in ("allow_view", "block_download", "block_upload", "monitor", "block", "allow"):
        raise HTTPException(status_code=422, detail="invalid_action")
    rid = (body.rule_id or f"app-{host}-{action}")[:128]
    try:
        doc = await casb.upsert_rule(
            rule_id=rid,
            host=host,
            action=action,
            tenant_id=tenant,
            path_prefix=body.path_prefix or "",
            pack_id=None,
            enabled=True,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {
        "ok": True,
        "rule": casb.serialize_rule(doc),
        "honesty": casb.HONESTY,
        "claims": {
            "full_saas_api_casb": False,
            "vendor_api": False,
            "content_inspection": False,
        },
    }


@router.delete("/policy/casb/app-rule/{rule_id}", dependencies=_CASB)
async def casb_delete_app_rule(
    rule_id: str,
    principal: Identity = Depends(require_role("admin")),
):
    """Delete one CASB-lite app rule (Access Outside systems adapter)."""
    if not config.FF_CASB_ENABLED:
        raise HTTPException(status_code=503, detail="casb_disabled")
    tenant = (principal.tenant_id or "global").strip() or "global"
    rid = (rule_id or "").strip()[:128]
    if not rid:
        raise HTTPException(status_code=422, detail="rule_id_required")
    n = await casb.delete_rules([rid], tenant_id=tenant)
    if n < 1:
        raise HTTPException(status_code=404, detail="rule_not_found")
    return {"ok": True, "deleted": rid, "honesty": casb.HONESTY}


@router.post("/policy/rego/preview")
async def policy_rego_preview(
    body: RegoPreviewBody,
    principal: Identity = Depends(require_role("auditor")),
):
    """R28-D / BG-3: form → Rego preview; apply when FF_OPA=true + confirm."""
    _ = principal
    if body.apply:
        # Admin/auditor can preview; apply needs admin (buyer-gated).
        return await rego_preview.apply_rego(
            confirm=bool(body.confirm),
            subject=body.subject,
            subject_value=body.subject_value,
            host=body.host,
            method=body.method,
            action=body.action,
            path_prefix=body.path_prefix,
        )
    return rego_preview.generate_rego_preview(
        subject=body.subject,
        subject_value=body.subject_value,
        host=body.host,
        method=body.method,
        action=body.action,
        path_prefix=body.path_prefix,
    )


@router.get("/policy/rego/status")
async def policy_rego_status(principal: Identity = Depends(require_role("auditor"))):
    """Preview always available; apply when FF_OPA=true + --confirm (buyer-gated)."""
    _ = principal
    ff = bool(config.FF_OPA_ENABLED)
    return {
        "preview_available": True,
        "ff_opa_enabled": ff,
        "apply_allowed": ff,
        "status": "ok",
        "policy_id": rego_preview.READABLE_POLICY_ID,
        "eval_path": rego_preview.READABLE_EVAL_PATH,
        "honesty": rego_preview.HONESTY,
        "claims": dict(rego_preview.CLAIMS),
        "banner": (
            "readable policy; not OT/NGFW; fail-open; /ready independent of OPA"
        ),
        "hint": (
            "Preview available; apply refused while FF_OPA=false."
            if not ff
            else "FF_OPA=true — apply with --confirm (buyer-gated enablement)."
        ),
    }


@router.get("/opa/status")
async def opa_status(principal: Identity = Depends(require_role("auditor"))):
    _ = principal
    if not config.FF_OPA_ENABLED:
        return _opa_honesty_off()
    up = await opa_client.ping_opa()
    return {
        "configured": True,
        "engine": "opa",
        "status": "ok" if up else "degraded",
        "ff_opa_enabled": True,
        "opa_up": up,
        "policy_path": config.OPA_POLICY_PATH,
        "honesty": (
            "OPA is reachable via sidecar facade."
            if up
            else "OPA is unavailable — readable-policy decisions may fail-open. /ready stays independent."
        ),
    }


@router.post("/opa/evaluate")
async def opa_evaluate(
    body: OpaEvaluateBody,
    principal: Identity = Depends(require_role("auditor")),
):
    if not config.FF_OPA_ENABLED:
        raise HTTPException(status_code=503, detail="opa_disabled")
    _ = principal
    inp: dict[str, Any] = {
        "host": (body.host or "").strip().lower().rstrip(".") or None,
        "user": body.user,
        "group": body.group,
        "method": (body.method or "GET").upper(),
        "device": body.device,
    }
    if body.extra:
        inp.update(body.extra)
    inp = {k: v for k, v in inp.items() if v is not None}
    result = await opa_client.evaluate(inp)
    return {"input": inp, **result}


@router.get("/policy/packs")
async def list_policy_packs(
    principal: Identity = Depends(require_role("auditor")),
    limit: int = Query(50, ge=1, le=200),
):
    tenant = (principal.tenant_id or "global").strip() or "global"
    docs = await packs.list_packs(tenant_id=tenant, limit=limit)
    items = [packs.serialize_pack(d) for d in docs]
    enabled = bool(config.FF_POLICY_PACKS_ENABLED)
    return {
        "items": items,
        "count": len(items),
        "catalog": packs.list_catalog(),
        "ff_policy_packs_enabled": enabled,
        "ff_casb_enabled": bool(config.FF_CASB_ENABLED),
        "configured": enabled and bool(config.FF_CASB_ENABLED),
        "status": (
            "ok"
            if enabled and config.FF_CASB_ENABLED
            else "not_configured"
        ),
        "honesty": (
            packs.HONESTY
            if enabled
            else "Policy pack import flag is off — list is read-only history if any. "
            + packs.HONESTY
        ),
        "claims": dict(getattr(packs, "CLAIMS", {})),
        "banner": "Starter templates only — not compliance-certified.",
    }


@router.get("/policy/packs/catalog")
async def policy_packs_catalog(principal: Identity = Depends(require_role("auditor"))):
    _ = principal
    return {
        "items": packs.list_catalog(),
        "honesty": packs.HONESTY,
        "ff_policy_packs_enabled": bool(config.FF_POLICY_PACKS_ENABLED),
    }


@router.post("/policy/import-pack")
async def import_policy_pack(
    body: ImportPackBody,
    principal: Identity = Depends(require_role("admin")),
):
    if not config.FF_POLICY_PACKS_ENABLED:
        raise HTTPException(status_code=503, detail="policy_packs_disabled")
    if not config.FF_CASB_ENABLED:
        raise HTTPException(status_code=503, detail="casb_disabled")
    tenant = (principal.tenant_id or "global").strip() or "global"
    text = (body.yaml or "").strip()
    source = "body"
    if not text and body.pack:
        try:
            path = packs.resolve_named_pack(body.pack)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail="pack_file_missing") from exc
        text = path.read_text(encoding="utf-8")
        source = str(path)
    if not text:
        raise HTTPException(status_code=422, detail="yaml_or_pack_required")
    try:
        doc = await packs.import_pack_yaml(
            text,
            tenant_id=tenant,
            dry_run=bool(body.dry_run),
            confirm_removes=bool(body.confirm_removes),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    if body.dry_run:
        return {"ok": True, "dry_run": True, "preview": doc, "source": source}
    return {
        "ok": True,
        "dry_run": False,
        "pack": packs.serialize_pack(doc),
        "delta": doc.get("delta"),
        "allowlist_conflicts": doc.get("allowlist_conflicts") or [],
        "honesty": doc.get("honesty") or packs.HONESTY,
        "claims": doc.get("claims") or dict(getattr(packs, "CLAIMS", {})),
        "source": source,
    }


@router.post("/policy/import-pack/lab-demo")
async def import_lab_demo_pack(
    principal: Identity = Depends(require_role("admin")),
    dry_run: bool = Query(False),
):
    """Load config/policy-packs/lab-demo.yaml (or bundled path)."""
    if not config.FF_POLICY_PACKS_ENABLED:
        raise HTTPException(status_code=503, detail="policy_packs_disabled")
    if not config.FF_CASB_ENABLED:
        raise HTTPException(status_code=503, detail="casb_disabled")
    path = Path((config.POLICY_PACK_LAB_DEMO_PATH or "").strip() or "/config/policy-packs/lab-demo.yaml")
    if not path.is_file():
        raise HTTPException(status_code=404, detail="lab_demo_pack_missing")
    tenant = (principal.tenant_id or "global").strip() or "global"
    text = path.read_text(encoding="utf-8")
    doc = await packs.import_pack_yaml(text, tenant_id=tenant, dry_run=dry_run)
    if dry_run:
        return {"ok": True, "dry_run": True, "preview": doc, "source": str(path)}
    return {
        "ok": True,
        "pack": packs.serialize_pack(doc),
        "delta": doc.get("delta"),
        "allowlist_conflicts": doc.get("allowlist_conflicts") or [],
        "honesty": doc.get("honesty") or packs.HONESTY,
        "source": str(path),
    }


@router.post("/policy/import-pack/{pack_name}")
async def import_named_sector_pack(
    pack_name: str,
    principal: Identity = Depends(require_role("admin")),
    dry_run: bool = Query(False),
    confirm_removes: bool = Query(False),
):
    """PR28+R28-A: import edu|bank|gov|*-hardened|lab-demo from POLICY_PACKS_DIR."""
    if not config.FF_POLICY_PACKS_ENABLED:
        raise HTTPException(status_code=503, detail="policy_packs_disabled")
    if not config.FF_CASB_ENABLED:
        raise HTTPException(status_code=503, detail="casb_disabled")
    try:
        path = packs.resolve_named_pack(pack_name)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="pack_file_missing") from exc
    tenant = (principal.tenant_id or "global").strip() or "global"
    text = path.read_text(encoding="utf-8")
    try:
        doc = await packs.import_pack_yaml(
            text,
            tenant_id=tenant,
            dry_run=dry_run,
            confirm_removes=confirm_removes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if dry_run:
        return {"ok": True, "dry_run": True, "preview": doc, "source": str(path)}
    return {
        "ok": True,
        "pack": packs.serialize_pack(doc),
        "delta": doc.get("delta"),
        "allowlist_conflicts": doc.get("allowlist_conflicts") or [],
        "honesty": doc.get("honesty") or packs.HONESTY,
        "claims": doc.get("claims") or dict(getattr(packs, "CLAIMS", {})),
        "source": str(path),
    }


@router.post("/audit/bundle")
async def create_audit_bundle(
    body: AuditBundleBody,
    principal: Identity = Depends(require_role("admin")),
):
    if not config.FF_AUDIT_BUNDLE_ENABLED:
        raise HTTPException(
            status_code=503,
            detail="audit_bundle_disabled",
        )
    tenant = (principal.tenant_id or "global").strip() or "global"
    meta = await audit_bundle.build_bundle(
        tenant_id=tenant,
        from_ts=body.from_ts,
        to_ts=body.to_ts,
        created_by=principal.user_id or "admin",
    )
    return {"ok": True, "bundle": meta}


@router.get("/audit/bundle/preview")
async def audit_bundle_preview(
    principal: Identity = Depends(require_role("auditor")),
    from_ts: float | None = Query(default=None),
    to_ts: float | None = Query(default=None),
):
    """F: read-only preview — policy sizes/diffs, visits, case counts (no ZIP write)."""
    if not config.FF_AUDIT_BUNDLE_ENABLED:
        raise HTTPException(status_code=503, detail="audit_bundle_disabled")
    tenant = (principal.tenant_id or "global").strip() or "global"
    preview = await audit_bundle.collect_preview(
        tenant_id=tenant, from_ts=from_ts, to_ts=to_ts
    )
    return {"ok": True, "preview": preview}


@router.get("/audit/bundle/status")
async def audit_bundle_status(principal: Identity = Depends(require_role("auditor"))):
    _ = principal
    enabled = bool(config.FF_AUDIT_BUNDLE_ENABLED)
    return {
        "configured": enabled,
        "status": "ok" if enabled else "not_configured",
        "ff_audit_bundle_enabled": enabled,
        "assembly": "v1-auditor-f",
        "check_alg": audit_bundle.CHECK_ALG,
        "honesty": (
            audit_bundle.HONESTY_CHECK_VALUE
            if enabled
            else "Audit bundle is not enabled — FF_AUDIT_BUNDLE_ENABLED is false."
        ),
        "signer_honesty": audit_bundle.HONESTY_SIGNER if enabled else None,
        "buyer_contents": [
            "policy_sizes",
            "policy_backups",
            "policy_diffs",
            "visits",
            "case_counts",
        ],
    }


@router.get("/fleet/sites")
async def fleet_sites(principal: Identity = Depends(require_role("auditor"))):
    """M3 multi-site picture — honesty stub until VictoriaMetrics/Gitea hub."""
    _ = principal
    if not config.FF_FLEET_ENABLED:
        return {
            "configured": False,
            "status": "not_configured",
            "ff_fleet_enabled": False,
            "sites": [],
            "honesty": (
                "Fleet / multi-site is not configured — this appliance is a single site. "
                "VictoriaMetrics federation and Gitea policy GitOps are later hub pieces."
            ),
        }
    # When flag on without hub: still honesty single-site
    return {
        "configured": True,
        "status": "single_site",
        "ff_fleet_enabled": True,
        "sites": [
            {
                "site_id": "local",
                "name": "This appliance",
                "role": "edge",
                "mgmt_ip": config.SWG_MGMT_IP or None,
                "data_ip": config.SWG_DATA_IP or None,
            }
        ],
        "honesty": "Single-site view only — central hub metrics/git not wired.",
    }
