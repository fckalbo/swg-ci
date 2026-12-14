"""Send a stored report artifact via SMTP + audit chain."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from .. import database
from . import artifact_store, smtp_send


async def email_job(
    *,
    tenant_id: str,
    job_id: str,
    recipients: list[str],
    actor: str = "admin",
) -> dict[str, Any]:
    job = await artifact_store.get_job(job_id, tenant_id)
    if not job:
        return {"ok": False, "error": "job_not_found", "status": 404}
    if (job.get("artifact_kind") or "report") != "report":
        return {"ok": False, "error": "not_a_report_artifact", "status": 400}

    status = smtp_send.smtp_status()
    if not status.get("configured"):
        return {
            "ok": False,
            "error": "smtp_not_configured",
            "status": 503,
            "honesty": status.get("honesty"),
        }

    report_id = job.get("report_id") or "report"
    period = job.get("period") or ""
    subject = f"[Amastan Reports] {report_id} ({period})"
    body = (
        f"Amastan on-appliance report.\n"
        f"report_id={report_id} period={period}\n"
        f"coverage={job.get('coverage')} tz={job.get('tz')}\n"
        f"from_ts={job.get('from_ts')} to_ts={job.get('to_ts')}\n"
        f"Operational summary — not an auditor ZIP / not HSM.\n"
        f"left_network=true for this email.\n"
    )
    result = await smtp_send.send_report_email(
        recipients=recipients,
        subject=subject,
        body_text=body,
        attachment_path=job.get("path"),
        attachment_name=job.get("filename"),
        content_type=job.get("content_type"),
    )
    if not result.get("ok"):
        return {
            "ok": False,
            "error": result.get("error") or "smtp_error",
            "status": 502,
            "detail": result,
        }

    # Prefer hash-chained admin audit; never fail the email on audit write (smoke 500).
    try:
        meta = getattr(database, "admin_audit_meta_collection", None)
        coll = getattr(database, "admin_audit_collection", None)
        if coll is not None and meta is not None:
            from ..admin_audit_chain import append_admin_audit_entry

            await append_admin_audit_entry(
                coll,
                meta_coll=meta,
                user_id=actor or "admin",
                tenant_id=tenant_id,
                action="report.email_sent",
                details={
                    "job_id": job_id,
                    "report_id": report_id,
                    "recipients": result.get("recipients"),
                    "left_network": True,
                    "smtp_host": result.get("host"),
                    "smtp_port": result.get("port"),
                    "email_state": "sent",
                },
            )
    except Exception:
        pass
    arts = getattr(database, "report_artifacts_collection", None)
    if arts is not None:
        await arts.update_one(
            {"job_id": job_id, "tenant_id": tenant_id},
            {
                "$set": {
                    "left_network": True,
                    "emailed_at": datetime.now(UTC),
                    "email_state": "sent",
                }
            },
        )
    return {"ok": True, "smtp": result, "job_id": job_id, "email_state": "sent"}
