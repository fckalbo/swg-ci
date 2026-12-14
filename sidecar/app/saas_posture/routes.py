"""Admin APIs for SaaS Data Posture (Microsoft 365)."""

from __future__ import annotations

import base64
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from ..auth import Identity, require_role
from ..modules import require_module
from . import advisory, connector, store, vault, worker
from .models import FORBIDDEN_COLLECTIONS, HONESTY

router = APIRouter(
    prefix="/api/v1/saas-posture",
    tags=["saas-data-posture"],
    dependencies=[require_module("casb")],
)


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


class ConfigureBody(BaseModel):
    entra_tenant_id: str = Field(..., min_length=1, max_length=128)
    app_id: str = Field(..., min_length=1, max_length=128)
    cert_pem_b64: str = Field(..., min_length=8)
    key_pem_b64: str = Field(..., min_length=8)
    sim_mode: bool = False
    cert_expires_at: str | None = Field(default=None, max_length=64)


class ChaosBody(BaseModel):
    chaos: str | None = Field(default=None, max_length=64)


@router.get("/status")
async def get_status(principal: Identity = Depends(require_role("auditor"))):
    payload = await connector.status_payload(_tenant(principal))
    payload["forbidden_writes"] = sorted(FORBIDDEN_COLLECTIONS)
    payload["honesty"] = HONESTY
    return payload


@router.get("/guide")
async def get_guide(principal: Identity = Depends(require_role("auditor"))):
    _ = principal
    return {
        "title": "Connect Microsoft 365 (read-only)",
        "steps": [
            "In Entra ID create an app registration (single-tenant).",
            "Upload a client certificate (not a client secret) for client-credentials.",
            "Grant application permissions: Sites.Read.All, Files.Read.All, Directory.Read.All — admin consent.",
            "Paste tenant ID, app (client) ID, certificate PEM, and private key PEM below.",
            "Amastan stores the key envelope-encrypted on disk — never in Mongo findings.",
        ],
        "honesty": HONESTY,
        "remediation_p0": False,
        "claims": {
            "full_saas_api_casb": False,
            "purview_replacement": False,
            "graph_write": False,
        },
    }


@router.post("/configure")
async def post_configure(
    body: ConfigureBody,
    principal: Identity = Depends(require_role("admin")),
):
    if not connector.feature_enabled():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="FF_SAAS_POSTURE is false",
        )
    try:
        cert_pem = base64.b64decode(body.cert_pem_b64.strip(), validate=True)
        key_pem = base64.b64decode(body.key_pem_b64.strip(), validate=True)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"invalid_pem_b64: {exc}") from exc
    if b"PRIVATE KEY" not in key_pem:
        raise HTTPException(status_code=400, detail="key_pem must contain PRIVATE KEY block")
    cert_exp = None
    if body.cert_expires_at:
        try:
            cert_exp = datetime.fromisoformat(body.cert_expires_at.replace("Z", "+00:00"))
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"invalid cert_expires_at: {exc}") from exc
    return await connector.configure(
        _tenant(principal),
        entra_tenant_id=body.entra_tenant_id.strip(),
        app_id=body.app_id.strip(),
        cert_pem=cert_pem,
        key_pem=key_pem,
        sim_mode=body.sim_mode,
        cert_expires_at=cert_exp,
    )


@router.post("/sim/enable")
async def post_sim_enable(principal: Identity = Depends(require_role("admin"))):
    if not connector.feature_enabled():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="FF_SAAS_POSTURE is false",
        )
    return await connector.enable_sim(_tenant(principal))


@router.post("/fixture/enable")
async def post_fixture_enable(principal: Identity = Depends(require_role("admin"))):
    """Lab HTTP harness using Dev Proxy–compatible mocks (not live M365)."""
    if not connector.feature_enabled():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="FF_SAAS_POSTURE is false",
        )
    return await connector.enable_fixture(_tenant(principal))


@router.post("/sync")
async def post_sync(principal: Identity = Depends(require_role("admin"))):
    if not connector.feature_enabled():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="FF_SAAS_POSTURE is false",
        )
    return await worker.run_sync_and_scan(_tenant(principal))


@router.post("/revoke")
async def post_revoke(principal: Identity = Depends(require_role("admin"))):
    if not connector.feature_enabled():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="FF_SAAS_POSTURE is false",
        )
    return await connector.revoke_consent(_tenant(principal))


@router.post("/chaos")
async def post_chaos(
    body: ChaosBody,
    principal: Identity = Depends(require_role("admin")),
):
    """Lab-only chaos inject for verify band."""
    if not connector.feature_enabled():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="FF_SAAS_POSTURE is false",
        )
    try:
        return await connector.inject_chaos(_tenant(principal), body.chaos)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/inventory")
async def get_inventory(
    limit: int = Query(100, ge=1, le=500),
    principal: Identity = Depends(require_role("auditor")),
):
    rows = await store.list_inventory(_tenant(principal), limit=limit)
    for r in rows:
        r.pop("_id", None)
    return {"items": rows, "count": len(rows), "honesty": HONESTY}


@router.get("/findings")
async def get_findings(
    status_filter: str | None = Query("open", alias="status"),
    owner_upn: str | None = Query(None),
    limit: int = Query(100, ge=1, le=500),
    principal: Identity = Depends(require_role("auditor")),
):
    rows = await store.list_findings(
        _tenant(principal),
        status=status_filter,
        owner_upn=owner_upn,
        limit=limit,
    )
    return {
        "findings": rows,
        "count": len(rows),
        "honesty": HONESTY,
        "remediation": "not_in_p0",
    }


@router.get("/findings/{finding_id}")
async def get_finding_detail(
    finding_id: str,
    principal: Identity = Depends(require_role("auditor")),
):
    tid = _tenant(principal)
    doc = await store.get_finding(tid, finding_id)
    if not doc:
        raise HTTPException(status_code=404, detail="finding_not_found")
    inv = await store.get_inventory_item(tid, str(doc.get("item_id") or ""))
    web_url = (inv or {}).get("web_url") if inv else None
    if not web_url and str(doc.get("item_id") or "").startswith("oauth:"):
        web_url = "https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps"
    if not web_url and str(doc.get("item_id") or "").startswith("guest:"):
        web_url = "https://entra.microsoft.com/#view/Microsoft_AAD_UsersAndTenants"
    adv = await advisory.outside_allow_for_finding(tid, web_url=web_url)
    return {
        "finding": doc,
        "inventory": inv,
        "m365_deep_link": web_url,
        "remediation_copy": worker.remediation_copy(doc, web_url=web_url),
        "outside_allow_advisory": adv,
        "honesty": HONESTY,
        "remediation": "not_in_p0",
        "claims": {
            "full_saas_api_casb": False,
            "graph_write": False,
            "auto_revoke": False,
        },
    }


@router.delete("/vault")
async def delete_vault(principal: Identity = Depends(require_role("admin"))):
    tid = _tenant(principal)
    removed = vault.clear_vault(tid)
    await store.upsert_connector(
        tid,
        {"state": "not_configured", "reason": None, "sim_mode": False, "last_error": None},
    )
    return {"removed": removed, "status": await connector.status_payload(tid)}


@router.get("/honesty")
async def get_honesty(principal: Identity = Depends(require_role("auditor"))) -> dict[str, Any]:
    st = await connector.status_payload(_tenant(principal))
    level = "WARN"
    if connector.feature_enabled() and st.get("state") == "connected":
        level = "OK"
    return {
        "sensor_id": "saas_data_posture",
        "level": level,
        "ff_saas_posture": connector.feature_enabled(),
        "state": st.get("state"),
        "detail": st.get("detail") or st.get("honesty"),
        "claims": {
            "full_saas_api_casb": False,
            "purview_replacement": False,
            "casb_lite_decide": False,
            "ad_writeback": False,
            "remediation_p0": False,
        },
        "honesty": HONESTY,
    }
