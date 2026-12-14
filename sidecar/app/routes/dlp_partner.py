"""Partner / EDR ingest for USB and file-exfil events into the DLP ledger."""

from __future__ import annotations

import logging
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from ..admin_audit_chain import guarded_admin_change
from ..auth import Identity
from ..dlp import ueba as ueba_mod
from ..dlp.sensitivity import classify_sensitivity
from ..dlp.verdict import settle_dlp_event
from ..licensing.guard import require_feature
from ..licensing.schema import Feature, LicenseContext
from ..licensing.store import get_active_lic_id
from ..modules import require_module
from ..rbac import require_role

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/v1/admin/dlp/partner",
    tags=["dlp-partner"],
    dependencies=[require_module("dlp")],
)


class PartnerEvent(BaseModel):
    source: Literal["crowdstrike", "defender", "sentinelone", "other"] = "other"
    external_id: str | None = Field(None, max_length=256)
    user_id: str = Field(..., min_length=1, max_length=256)
    device_id: str | None = Field(None, max_length=256)
    path: str = Field(..., min_length=1, max_length=1024)
    file_hash: str | None = Field(None, max_length=128)
    file_size: int | None = Field(None, ge=0)
    dest_class: str = Field("usb", max_length=64)
    dest_label: str | None = Field(None, max_length=256)
    action: str = Field("copy", max_length=64)
    label: str | None = None
    occurred_at: str | None = None
    raw_summary: str | None = Field(None, max_length=1024)


class PartnerBatch(BaseModel):
    events: list[PartnerEvent] = Field(..., min_length=1, max_length=200)


@router.post("/events")
async def ingest_partner_events(
    body: PartnerBatch,
    request: Request = None,
    principal: Identity = Depends(require_role("admin")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_PARTNER_INGEST)),
) -> dict[str, Any]:
    """Ingest EDR/partner USB-file events into the unified ``dlp_events`` ledger."""
    tenant_id = (principal.tenant_id or "global").strip() or "global"
    sources = sorted({ev.source for ev in body.events})
    started = {
        "event_count": len(body.events),
        "source": sources[0] if len(sources) == 1 else ",".join(sources),
        "sources": sources,
    }

    async def perform() -> dict[str, Any]:
        lic_id = await get_active_lic_id() or "open-core"
        accepted = 0
        for ev in body.events:
            corr = f"partner-{ev.source}-{ev.external_id or uuid.uuid4().hex}"
            sens = classify_sensitivity(label=ev.label, path=ev.path)
            severity, reasons = await ueba_mod.boost_severity(
                tenant_id=tenant_id,
                user_id=ev.user_id,
                channel="partner",
                dest_class=ev.dest_class,
                sensitivity_class=sens.sensitivity_class,
                base_severity="high",
            )
            try:
                await settle_dlp_event(
                    correlation_id=corr[:128],
                    tenant_id=tenant_id,
                    lic_id=lic_id,
                    user_id=ev.user_id,
                    channel="partner",
                    verdict="ALLOW",
                    triggered_rule=f"partner:{ev.source}",
                    risk_action="alert",
                    filename_meta=ev.path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1],
                    dest_host=ev.dest_label,
                    content_length=int(ev.file_size or 0),
                    match_count=1,
                    scan_path="partner",
                    file_hash=ev.file_hash,
                    file_size=ev.file_size,
                    dest_class=ev.dest_class,
                    dest_label=ev.dest_label,
                    sensitivity_class=sens.sensitivity_class,
                    sensitivity_signals=sens.signals,
                    device_id=ev.device_id,
                    action=ev.action,
                    severity=severity,
                    partner_source=ev.source,
                    extra={
                        "ueba_reasons": reasons,
                        "occurred_at": ev.occurred_at,
                        "raw_summary": ev.raw_summary,
                    },
                )
                accepted += 1
            except Exception:
                logger.exception("partner ingest failed corr=%s", corr)
        return {"accepted": accepted, "tenant_id": tenant_id, "source": started["source"]}

    return await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant_id,
        action="dlp_partner_events_ingest",
        started_details=started,
        perform=perform,
        completed_details=lambda out: {
            "accepted": out.get("accepted"),
            "source": out.get("source") or started["source"],
        },
    )
