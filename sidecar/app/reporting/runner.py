"""Run a report job: window → generate → artifact store."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from .. import config, database
from ..retention_settings import activity_days_for_reads
from . import artifact_store, generators
from .catalog import get_report
from .time_window import compute_window, period_exceeds_retention

logger = logging.getLogger(__name__)


async def _licensed(feature: str) -> bool:
    """Licensed report add-ons follow SWG_LICENSE_ENFORCE like the route guards."""
    if not config.SWG_LICENSE_ENFORCE:
        return True
    from ..licensing.guard import get_license_context

    ctx = await get_license_context()
    return ctx.has_feature(feature)


async def run_report_job(
    *,
    report_id: str,
    period: str,
    boundary: str = "rolling",
    fmt: str = "csv",
    tenant_id: str = "global",
    created_by: str = "admin",
    left_network: bool = False,
    leader_epoch: str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    meta = get_report(report_id)
    if not meta:
        return {"ok": False, "error": "unknown_report", "status": 404}

    fmt_l = (fmt or "csv").strip().lower()
    if fmt_l not in ("csv", "html", "pdf"):
        return {"ok": False, "error": "invalid_format", "status": 400}
    if fmt_l not in (meta.get("formats") or ["csv"]):
        return {"ok": False, "error": "format_not_allowed", "status": 400}

    retention = await activity_days_for_reads()
    tz_name = (getattr(config, "REPORT_TZ", None) or getattr(config, "TZ", None) or "UTC")

    blocked = period_exceeds_retention(period, retention)
    if blocked and not force:
        return {
            "ok": False,
            "error": "period_exceeds_retention",
            "status": 409,
            "data_retention_days": retention,
            "period": period,
            "honesty": (
                f"Hard block: period {period} needs a longer window than "
                f"TRAFFIC_RETENTION_DAYS={retention}. Raise retention or pick a shorter period."
            ),
        }

    try:
        window = compute_window(period, boundary=boundary, tz_name=str(tz_name))
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "status": 400}

    coverage = "partial" if blocked else "full"
    # Even if force, stamp partial when retention shorter than window
    if period_exceeds_retention(period, retention):
        coverage = "partial"

    honesty = [str(meta.get("honesty") or "")]
    if coverage == "partial":
        honesty.append(
            f"coverage=partial: data_retention_days={retention} may be shorter than period window"
        )

    # S-10: measured earliest_record_ts — shrink coverage when window starts before data
    earliest_iso: str | None = None
    try:
        coll = getattr(database, "mongo_collection", None)
        if coll is not None and report_id in (
            "web_activity_summary",
            "ops_brief",
            "dlp_detections",
        ):
            first = await coll.find_one(
                {"tenant_id": tenant_id},
                sort=[("timestamp", 1)],
            )
            ts = first.get("timestamp") if first else None
            if isinstance(ts, datetime):
                earliest_iso = ts.astimezone(UTC).isoformat()
                earliest_epoch = ts.astimezone(UTC).timestamp()
                if earliest_epoch > float(window["from_ts"]) + 1:
                    coverage = "partial"
                    honesty.append(
                        f"coverage=partial: earliest_record_ts={earliest_iso} after window start"
                    )
            elif ts is not None:
                earliest_iso = str(ts)
    except Exception:
        honesty.append("earliest_record_ts=unmeasured")

    job_id = artifact_store.new_job_id()
    epoch = leader_epoch or getattr(database, "background_leader_value", None) or "unknown"
    dedupe = (
        f"{tenant_id}|{report_id}|{period}|{window['from_ts']:.0f}|{window['to_ts']:.0f}|{fmt_l}|{epoch}"
    )

    note = (
        f"period={period} boundary={window['boundary']} tz={window['tz']} "
        f"from={window['from_iso']} to={window['to_iso']} coverage={coverage}"
        + (f" earliest_record_ts={earliest_iso}" if earliest_iso else "")
    )

    try:
        if report_id == "ops_brief":
            if fmt_l == "csv":
                return {
                    "ok": False,
                    "error": "format_not_allowed",
                    "status": 400,
                    "honesty": "Ops brief is HTML/PDF only — use drill-down reports for CSV.",
                }
            body, ctype = await generators.generate_ops_brief(
                tenant_id=tenant_id,
                from_ts=window["from_ts"],
                to_ts=window["to_ts"],
                fmt=fmt_l,
                manifest_note=note,
                retention_days=retention,
            )
        elif report_id == "web_activity_summary":
            body, ctype = await generators.generate_web_activity(
                tenant_id=tenant_id,
                from_ts=window["from_ts"],
                to_ts=window["to_ts"],
                fmt=fmt_l,
                manifest_note=note,
            )
        elif report_id == "dlp_detections":
            body, ctype = await generators.generate_dlp(
                tenant_id=tenant_id,
                from_ts=window["from_ts"],
                to_ts=window["to_ts"],
                fmt=fmt_l,
                manifest_note=note,
            )
        elif report_id == "genai_usage":
            if not await _licensed("genai_usage_report"):
                return {
                    "ok": False,
                    "error": "license_feature_required",
                    "feature": "genai_usage_report",
                    "status": 403,
                }
            from .genai import generate_genai_usage

            body, ctype = await generate_genai_usage(
                tenant_id=tenant_id,
                from_ts=window["from_ts"],
                to_ts=window["to_ts"],
                fmt=fmt_l,
                manifest_note=note,
            )
        elif report_id == "fleet_readiness":
            body, ctype = await generators.generate_fleet(
                tenant_id=tenant_id,
                from_ts=window["from_ts"],
                to_ts=window["to_ts"],
                fmt=fmt_l,
                manifest_note=note,
            )
        else:
            return {"ok": False, "error": "unknown_report", "status": 404}
    except Exception:
        logger.exception("report generate failed report_id=%s", report_id)
        return {"ok": False, "error": "generate_failed", "status": 500}

    ext = {"csv": "csv", "html": "html", "pdf": "pdf"}.get(fmt_l, "bin")
    filename = f"{report_id}-{period}-{job_id[:12]}.{ext}"
    manifest = artifact_store.build_manifest(
        artifact_kind="report",
        report_id=report_id,
        period=period,
        boundary=window["boundary"],
        from_ts=window["from_ts"],
        to_ts=window["to_ts"],
        tz=window["tz"],
        data_retention_days=retention,
        coverage=coverage,
        left_network=left_network,
        honesty_markers=honesty,
        extra={
            "from_iso": window["from_iso"],
            "to_iso": window["to_iso"],
            "format": fmt_l,
            "title": meta.get("title"),
            "earliest_record_ts": earliest_iso,
        },
    )
    try:
        saved = await artifact_store.save_bytes(
            job_id=job_id,
            tenant_id=tenant_id,
            artifact_kind="report",
            filename=filename,
            body=body,
            content_type=ctype,
            manifest=manifest,
            created_by=created_by,
            leader_epoch=str(epoch),
            dedupe_key=dedupe,
        )
    except OSError as exc:
        # W2-PF10 (finding 22): the report directory cannot be written (on the proof image: /data was root's
        # and the sidecar runs as uid 10005); this escaped as a bare "Internal server error".
        where = artifact_store.configured_root()
        logger.warning("report save failed report_id=%s dir=%s: %s", report_id, where, exc)
        return {
            "ok": False,
            "error": "report_storage_unavailable",
            "status": 503,
            "honesty": (
                f"The report was made but cannot be saved: {where} is not writable by the gateway "
                f"({exc.strerror or type(exc).__name__}). Ask your installer to check the report storage volume."
            ),
        }
    result = {
        "ok": True,
        "job_id": saved.get("job_id") or job_id,
        "deduped": bool(saved.get("deduped")),
        "filename": saved.get("filename"),
        "size_bytes": saved.get("size_bytes"),
        "content_type": ctype,
        "manifest": saved.get("manifest") or manifest,
        "period": period,
        "from_ts": window["from_ts"],
        "to_ts": window["to_ts"],
        "tz": window["tz"],
        "coverage": coverage,
        "data_retention_days": retention,
    }
    try:
        from ..tasks.adapters import publish_job_as_task

        await publish_job_as_task(
            kind="report.export",
            job_id=str(result["job_id"]),
            started_by=created_by or "admin",
            status="done",
            title_key="task.title.reportExport",
            message=f"{report_id} {period}",
            tenant_id=tenant_id,
            cancellable=False,
        )
    except Exception:  # noqa: BLE001
        logger.exception("tasks adapter: report.export publish failed")
    return result
