"""Reports API — /api/v1/reports/*"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field

from .. import config, database
from ..auth import Identity, require_role
from . import artifact_store, email_jobs, runner, schedules, smtp_send
from .catalog import list_catalog
from .time_window import period_exceeds_retention

router = APIRouter(prefix="/api/v1/reports", tags=["reports"])


class JobBody(BaseModel):
    report_id: str = Field(..., max_length=64)
    period: str = Field(..., max_length=16)
    boundary: str = Field(default="rolling", max_length=16)
    format: str = Field(default="csv", max_length=8)


class EmailBody(BaseModel):
    recipients: list[str] = Field(default_factory=list, max_length=20)


class ScheduleBody(BaseModel):
    enabled: bool = False
    cadence: str = Field(..., max_length=16)
    local_time: str = Field(default="08:00", max_length=8)
    weekday: int | None = Field(default=0, ge=0, le=6)
    email_enabled: bool = False
    recipients: list[str] = Field(default_factory=list)
    hourly_email_confirmed: bool = False
    format: str = Field(default="csv", max_length=8)


@router.get("/catalog")
async def reports_catalog(principal: Identity = Depends(require_role("auditor"))):
    _ = principal
    retention = int(getattr(config, "TRAFFIC_RETENTION_DAYS", 30) or 30)
    items = list_catalog()
    for it in items:
        blocked = {
            p: period_exceeds_retention(p, retention) for p in (it.get("allowed_periods") or [])
        }
        it["period_hard_blocked"] = blocked
    return {
        "ok": True,
        "items": items,
        "data_retention_days": retention,
        "boundary_default": "rolling",
        "boundary_ui_v1": ["rolling"],
        "smtp": smtp_send.smtp_status(),
        "honesty": (
            "Reports are on-appliance human summaries (csv/html/pdf). "
            "Audit evidence ZIP is a separate page. PDF is not HSM-signed auditor evidence. "
            "Cadence must equal period in v1."
        ),
    }


@router.get("/smtp/status")
async def reports_smtp_status(principal: Identity = Depends(require_role("auditor"))):
    _ = principal
    return {"ok": True, **smtp_send.smtp_status()}


@router.get("/retention-check")
async def retention_check(
    period: str = Query(..., max_length=16),
    principal: Identity = Depends(require_role("auditor")),
):
    _ = principal
    retention = int(getattr(config, "TRAFFIC_RETENTION_DAYS", 30) or 30)
    blocked = period_exceeds_retention(period, retention)
    return {
        "period": period,
        "data_retention_days": retention,
        "hard_blocked": blocked,
        "honesty": (
            f"period {period} exceeds TRAFFIC_RETENTION_DAYS={retention}"
            if blocked
            else "period fits retention"
        ),
    }


@router.post("/jobs")
async def create_job(
    body: JobBody,
    principal: Identity = Depends(require_role("admin")),
):
    tenant = (principal.tenant_id or "global").strip() or "global"
    # v1 UI only rolling
    boundary = (body.boundary or "rolling").strip().lower()
    if boundary != "rolling":
        # Accept calendar for API forward-compat but do not expose in UI yet
        if boundary != "calendar":
            raise HTTPException(status_code=400, detail="invalid_boundary")
    result = await runner.run_report_job(
        report_id=body.report_id,
        period=body.period,
        boundary=boundary,
        fmt=body.format,
        tenant_id=tenant,
        created_by=principal.user_id or "admin",
        leader_epoch=str(getattr(database, "background_leader_value", None) or "api"),
    )
    if not result.get("ok"):
        raise HTTPException(status_code=int(result.get("status") or 400), detail=result)
    return result


@router.get("/jobs")
async def list_jobs(
    report_id: str | None = None,
    period: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    principal: Identity = Depends(require_role("auditor")),
):
    tenant = (principal.tenant_id or "global").strip() or "global"
    items = await artifact_store.list_jobs(
        tenant_id=tenant,
        report_id=report_id,
        period=period,
        artifact_kind="report",
        limit=limit,
    )
    return {"ok": True, "items": items}


@router.get("/jobs/{job_id}")
async def get_job(job_id: str, principal: Identity = Depends(require_role("auditor"))):
    tenant = (principal.tenant_id or "global").strip() or "global"
    job = await artifact_store.get_job(job_id, tenant)
    if not job:
        raise HTTPException(status_code=404, detail="job_not_found")
    return {"ok": True, "job": job}


@router.get("/jobs/{job_id}/download")
async def download_job(job_id: str, principal: Identity = Depends(require_role("auditor"))):
    tenant = (principal.tenant_id or "global").strip() or "global"
    job = await artifact_store.get_job(job_id, tenant)
    if not job:
        raise HTTPException(status_code=404, detail="job_not_found")
    # S-13: never serve Audit ZIP via Reports download
    if (job.get("artifact_kind") or "report") != "report":
        raise HTTPException(status_code=404, detail="not_a_report_artifact")
    body = await artifact_store.read_job_bytes(job)
    if body is None:
        raise HTTPException(status_code=404, detail="artifact_missing")
    filename = job.get("filename") or f"{job_id}.bin"
    ctype = job.get("content_type") or "application/octet-stream"
    return Response(
        content=body,
        media_type=ctype,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/jobs/{job_id}/email")
async def email_existing_job(
    job_id: str,
    body: EmailBody,
    principal: Identity = Depends(require_role("admin")),
):
    tenant = (principal.tenant_id or "global").strip() or "global"
    result = await email_jobs.email_job(
        tenant_id=tenant,
        job_id=job_id,
        recipients=body.recipients,
        actor=principal.user_id or "admin",
    )
    if not result.get("ok"):
        raise HTTPException(status_code=int(result.get("status") or 400), detail=result)
    return result


@router.get("/schedules")
async def get_all_schedules(principal: Identity = Depends(require_role("auditor"))):
    tenant = (principal.tenant_id or "global").strip() or "global"
    items = await schedules.list_schedules(tenant)
    return {"ok": True, "items": items}


@router.get("/schedules/{report_id}")
async def get_one_schedule(report_id: str, principal: Identity = Depends(require_role("auditor"))):
    tenant = (principal.tenant_id or "global").strip() or "global"
    doc = await schedules.get_schedule(tenant, report_id)
    return {"ok": True, "schedule": doc}


@router.put("/schedules/{report_id}")
async def put_schedule(
    report_id: str,
    body: ScheduleBody,
    principal: Identity = Depends(require_role("admin")),
):
    tenant = (principal.tenant_id or "global").strip() or "global"
    retention = int(getattr(config, "TRAFFIC_RETENTION_DAYS", 30) or 30)
    if body.enabled and period_exceeds_retention(body.cadence, retention):
        raise HTTPException(
            status_code=409,
            detail={
                "error": "period_exceeds_retention",
                "cadence": body.cadence,
                "data_retention_days": retention,
                "honesty": (
                    f"Hard block: cannot schedule {body.cadence} when "
                    f"TRAFFIC_RETENTION_DAYS={retention}"
                ),
            },
        )
    try:
        doc = await schedules.upsert_schedule(
            tenant_id=tenant,
            report_id=report_id,
            enabled=body.enabled,
            cadence=body.cadence,
            local_time=body.local_time,
            weekday=body.weekday,
            email_enabled=body.email_enabled,
            recipients=body.recipients,
            hourly_email_confirmed=body.hourly_email_confirmed,
            fmt=body.format,
            updated_by=principal.user_id or "admin",
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, "schedule": doc}
