"""Admin integrations API."""

from __future__ import annotations

import io
import json
import tarfile
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from ..admin_audit_chain import guarded_admin_change, record_admin_change
from ..auth import Identity
from ..modules import require_module
from ..rbac import require_role
from .log_export import (
    enterprise_sku_ok,
    get_log_export_config,
    normalize_format,
    sample_export_event,
    save_log_export_config,
)
from .export_buffer import export_buffer_stats
from .siem_format import format_event_line

router = APIRouter(prefix="/admin/integrations", tags=["integrations"])


class LogExportBody(BaseModel):
    enabled: bool = False
    destination_type: str = Field(default="none", pattern="^(none|webhook|syslog)$")
    webhook_url: str = ""
    syslog_host: str = ""
    syslog_port: int = Field(default=514, ge=1, le=65535)
    format: str = Field(default="json", pattern="^(json|cef|leef)$")
    include_investigation_cases: bool = True
    include_notifications: bool = True
    batch_size: int = Field(default=100, ge=10, le=1000)
    batch_interval_sec: int = Field(default=5, ge=1, le=300)


class ConsentBody(BaseModel):
    consent: bool = False


def _webhook_host(url: str) -> str:
    """Host of a webhook URL for the trail. The path and query can carry a token: never recorded."""
    try:
        return (urlsplit((url or "").strip()).hostname or "").lower()
    except ValueError:
        return ""


@router.get("/log-export")
async def read_log_export(
    principal: Identity = Depends(require_role("admin")),
) -> dict[str, Any]:
    cfg = await get_log_export_config()
    cfg.pop("webhook_url", None)  # mask in GET — use PUT to set
    stats = await export_buffer_stats()
    cfg.update(stats)
    cfg["enterprise_sku"] = enterprise_sku_ok()
    cfg["format"] = normalize_format(str(cfg.get("format") or "json"))
    return cfg


@router.put("/log-export")
async def write_log_export(
    body: LogExportBody,
    request: Request = None,
    principal: Identity = Depends(require_role("admin")),
) -> dict[str, Any]:
    payload = body.model_dump()
    payload["format"] = normalize_format(payload.get("format"))
    started = {
        "enabled": body.enabled,
        "destination_type": body.destination_type,
        "webhook_host": _webhook_host(body.webhook_url),
        "syslog_host": body.syslog_host.strip(),
        "syslog_port": body.syslog_port,
        "format": payload["format"],
        "include_investigation_cases": body.include_investigation_cases,
        "include_notifications": body.include_notifications,
    }

    async def perform() -> dict[str, Any]:
        try:
            return await save_log_export_config(payload)
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    saved = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        action="siem_destination_set",
        started_details=started,
        perform=perform,
        completed_details=lambda _s: started,
    )
    saved["enterprise_sku"] = enterprise_sku_ok()
    return saved


@router.post("/log-export/test")
async def test_log_export(
    principal: Identity = Depends(require_role("admin")),
) -> dict[str, Any]:
    """Best-effort live send when syslog/webhook enabled; never claims SIEM replacement."""
    event = sample_export_event()
    cfg = await get_log_export_config()
    if not cfg.get("enabled"):
        return {
            "status": "skipped",
            "message": "Log export disabled",
            "sample": event,
            "honesty": cfg.get("honesty"),
        }
    fmt = normalize_format(str(cfg.get("format") or "json"))
    line = format_event_line(event, fmt)
    dest = str(cfg.get("destination_type") or "none")
    if dest == "syslog":
        host = str(cfg.get("syslog_host") or "").strip()
        port = int(cfg.get("syslog_port") or 514)
        if not host:
            return {"status": "error", "message": "syslog_host required", "sample": event}
        from ..workers.siem_forwarder import send_syslog_lines

        ok = await send_syslog_lines([line], host=host, port=port)
        return {
            "status": "ok" if ok else "error",
            "message": (
                f"Test {fmt} line {'sent' if ok else 'failed'} to syslog {host}:{port} "
                "(sends to your SIEM — does not replace SIEM)"
            ),
            "sample": event,
            "line_preview": line[:400],
            "honesty": cfg.get("honesty"),
        }
    if dest == "webhook":
        url = str(cfg.get("webhook_url") or "").strip()
        if not url:
            return {
                "status": "not_sent",
                "message": "not sent: webhook URL is not configured",
                "sample": event,
                "line_preview": line[:400],
                "honesty": cfg.get("honesty"),
            }
        import httpx

        from ..workers.siem_forwarder import _post_siem_event

        # Same sender + validation path the forwarder uses (_post_siem_event):
        # circuit check, URL resolve, retries/backoff, spill/DLQ on failure.
        try:
            async with httpx.AsyncClient() as client:
                ok = await _post_siem_event(client, event)
        except Exception as exc:  # noqa: BLE001
            return {
                "status": "not_sent",
                "message": f"not sent: {exc}",
                "sample": event,
                "line_preview": line[:400],
                "honesty": cfg.get("honesty"),
            }
        cfg_after = await get_log_export_config()
        if ok:
            return {
                "status": "ok",
                # _post_siem_event returns bool; True means the SIEM answered HTTP 2xx.
                "status_code": 200,
                "message": "Test sent · your SIEM answered HTTP 2xx",
                "sample": event,
                "line_preview": line[:400],
                "honesty": cfg.get("honesty"),
            }
        err = str(cfg_after.get("last_error") or "").strip() or "delivery failed"
        return {
            "status": "not_sent",
            "message": f"not sent: {err}",
            "sample": event,
            "line_preview": line[:400],
            "honesty": cfg.get("honesty"),
        }
    return {
        "status": "not_sent",
        "message": "not sent: no destination configured",
        "sample": event,
        "line_preview": line[:400],
        "honesty": cfg.get("honesty"),
    }


@router.get("/log-export/sample-payload")
async def download_sample_payload(
    principal: Identity = Depends(require_role("admin")),
) -> StreamingResponse:
    payload = json.dumps(sample_export_event(), indent=2)
    return StreamingResponse(
        iter([payload]),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="swg-siem-sample.json"'},
    )


@router.post("/diagnostics/support-bundle")
async def support_bundle(
    body: ConsentBody,
    principal: Identity = Depends(require_role("superadmin")),
) -> StreamingResponse:
    """Platform diagnostics only — no browsing history by default."""
    if not body.consent:
        raise HTTPException(status_code=400, detail="consent required")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        meta = json.dumps(
            {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "includes_browsing_history": False,
                "generator": "ai-swg-support-bundle",
            },
            indent=2,
        ).encode()
        info = tarfile.TarInfo(name="bundle-meta.json")
        info.size = len(meta)
        tar.addfile(info, io.BytesIO(meta))
    buf.seek(0)
    return StreamingResponse(
        buf,
        media_type="application/gzip",
        headers={"Content-Disposition": 'attachment; filename="swg-support-bundle.tar.gz"'},
    )


# ---------- PR25: external email.link emitter (Admin status / accept) ----------


class EmailEmitterAcceptBody(BaseModel):
    source_label: str = Field(default="external-mailer", min_length=1, max_length=128)
    token: str | None = Field(default=None, max_length=128)
    rotate_token: bool = False


@router.get("/email", dependencies=[require_module("mail")])
async def email_emitter_status(
    principal: Identity = Depends(require_role("auditor")),
) -> dict[str, Any]:
    """PR25: external mailer integration status — not_configured until accepted."""
    _ = principal
    from . import email_emitter

    return await email_emitter.status_payload()


@router.post("/email/accept", dependencies=[require_module("mail")])
async def email_emitter_accept(
    body: EmailEmitterAcceptBody,
    request: Request = None,
    principal: Identity = Depends(require_role("admin")),
) -> dict[str, Any]:
    """PR25: accept an external mailer source (--confirm via CLI). Not a mail gateway."""
    from . import email_emitter

    started = {
        "source_label": body.source_label,
        "token_supplied": body.token is not None,
        "rotate_token": body.rotate_token,
    }

    async def perform() -> dict[str, Any]:
        return await email_emitter.accept_source(
            operator=str(getattr(principal, "user_id", None) or "operator"),
            source_label=body.source_label,
            token=body.token,
            rotate_token=body.rotate_token,
        )

    try:
        return await guarded_admin_change(
            request,
            user_id=principal.user_id,
            tenant_id=principal.tenant_id or "global",
            action="email_source_accept",
            started_details=started,
            perform=perform,
            completed_details=lambda _o: started,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        if str(exc) == "not_configured":
            from . import email_emitter as ee

            raise HTTPException(
                status_code=503,
                detail={
                    "error": "not_configured",
                    "honesty": ee.HONESTY,
                    "ff_email_link_emitter": False,
                },
            ) from exc
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/email/clear", dependencies=[require_module("mail")])
async def email_emitter_clear(
    request: Request = None,
    principal: Identity = Depends(require_role("admin")),
) -> dict[str, Any]:
    """PR25: revoke accepted external mailer source."""
    from . import email_emitter

    async def perform() -> dict[str, Any]:
        return await email_emitter.clear_source(
            operator=str(getattr(principal, "user_id", None) or "operator"),
        )

    try:
        out = await guarded_admin_change(
            request,
            user_id=principal.user_id,
            tenant_id=principal.tenant_id or "global",
            action="email_source_clear",
            started_details={},
            perform=perform,
            completed_details=lambda _o: {},
        )
        out["ok"] = True
        return out
    except RuntimeError as exc:
        if str(exc) == "not_configured":
            raise HTTPException(
                status_code=503,
                detail={"error": "not_configured", "honesty": email_emitter.HONESTY},
            ) from exc
        raise HTTPException(status_code=503, detail=str(exc)) from exc
