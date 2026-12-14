"""Admin APIs for DLP sensitivity policy, fingerprints, and company markers."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from ..admin_audit_chain import guarded_admin_change, record_admin_change
from ..auth import Identity
from ..dlp import fingerprints as fp_mod
from ..dlp import policy as policy_mod
from ..dlp.sensitivity import SensitivityClass, classify_sensitivity
from ..licensing.guard import require_feature
from ..licensing.schema import Feature, LicenseContext
from ..modules import require_module
from ..rbac import require_role

router = APIRouter(
    prefix="/api/v1/admin/dlp",
    tags=["dlp-policy"],
    dependencies=[require_module("dlp")],
)


class PolicyPatch(BaseModel):
    matrix: dict[str, dict[str, str]] | None = None
    company_markers: list[str] | None = None
    sync_folder_roots: list[str] | None = None
    endpoint: dict[str, Any] | None = None


class FingerprintBody(BaseModel):
    file_hash: str = Field(..., min_length=16, max_length=128)
    sensitivity_class: SensitivityClass = "Confidential"
    name: str = ""
    similarity_hash: str | None = None


class ClassifyPreviewBody(BaseModel):
    text: str = ""
    label: str | None = None
    path: str | None = None
    signature_ids: list[str] = Field(default_factory=list)
    file_hash: str | None = None


@router.get("/policy")
async def get_dlp_policy(
    principal: Identity = Depends(require_role("auditor")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> dict[str, Any]:
    tenant_id = (principal.tenant_id or "global").strip() or "global"
    return await policy_mod.get_policy(tenant_id)


@router.put("/policy")
async def put_dlp_policy(
    body: PolicyPatch,
    request: Request = None,
    principal: Identity = Depends(require_role("admin")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> dict[str, Any]:
    tenant_id = (principal.tenant_id or "global").strip() or "global"
    patch = body.model_dump(exclude_none=True)
    started: dict[str, Any] = {"fields": sorted(patch)}
    for key in ("company_markers", "sync_folder_roots"):
        if key in patch:
            started[f"{key}_count"] = len(patch[key])
    if "matrix" in patch:
        started["matrix"] = patch["matrix"]

    async def perform() -> dict[str, Any]:
        try:
            return await policy_mod.save_policy(tenant_id, patch)
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    return await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant_id,
        action="dlp_policy_update",
        started_details=started,
        perform=perform,
        completed_details=lambda _s: started,
    )


@router.get("/fingerprints")
async def list_fingerprints(
    principal: Identity = Depends(require_role("auditor")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> dict[str, Any]:
    tenant_id = (principal.tenant_id or "global").strip() or "global"
    items = await fp_mod.list_fingerprints(tenant_id)
    return {"items": items, "tenant_id": tenant_id}


@router.post("/fingerprints")
async def add_fingerprint(
    body: FingerprintBody,
    request: Request = None,
    principal: Identity = Depends(require_role("admin")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> dict[str, Any]:
    tenant_id = (principal.tenant_id or "global").strip() or "global"
    started = {"name": body.name, "sensitivity_class": body.sensitivity_class}

    async def perform() -> dict[str, Any]:
        try:
            return await fp_mod.add_fingerprint(
                tenant_id=tenant_id,
                file_hash=body.file_hash,
                sensitivity_class=body.sensitivity_class,
                name=body.name,
                similarity=body.similarity_hash,
                created_by=principal.user_id or "admin",
            )
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    return await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant_id,
        action="dlp_fingerprint_add",
        started_details=started,
        perform=perform,
        completed_details=lambda saved: {
            "fingerprint_id": saved.get("id") if isinstance(saved, dict) else None,
            **started,
        },
    )


@router.delete("/fingerprints/{fingerprint_id}")
async def delete_fingerprint(
    fingerprint_id: str,
    request: Request = None,
    principal: Identity = Depends(require_role("admin")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> dict[str, Any]:
    tenant_id = (principal.tenant_id or "global").strip() or "global"
    started = {"fingerprint_id": fingerprint_id}

    async def perform() -> bool:
        ok = await fp_mod.delete_fingerprint(tenant_id=tenant_id, fingerprint_id=fingerprint_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Fingerprint not found")
        return ok

    await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant_id,
        action="dlp_fingerprint_delete",
        started_details=started,
        perform=perform,
        completed_details=lambda _o: started,
    )
    return {"status": "deleted", "fingerprint_id": fingerprint_id}


@router.post("/classify-preview")
async def classify_preview(
    body: ClassifyPreviewBody,
    principal: Identity = Depends(require_role("auditor")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> dict[str, Any]:
    """Explainability helper: show which sensitivity signals would win."""
    tenant_id = (principal.tenant_id or "global").strip() or "global"
    policy = await policy_mod.get_policy(tenant_id)
    fp_hit = None
    if body.file_hash:
        fp_hit = await fp_mod.match_fingerprint(tenant_id=tenant_id, file_hash=body.file_hash)
    result = classify_sensitivity(
        text=body.text,
        label=body.label,
        markers=list(policy.get("company_markers") or []),
        signature_ids=body.signature_ids,
        path=body.path,
        fingerprint_class=fp_hit["sensitivity_class"] if fp_hit else None,
        fingerprint_signal=fp_hit["signal"] if fp_hit else None,
    )
    actions = {
        ch: policy_mod.action_for(policy, sensitivity_class=result.sensitivity_class, channel=ch)
        for ch in ("web", "email", "endpoint")
    }
    return {"result": result.to_dict(), "channel_actions": actions, "tenant_id": tenant_id}
