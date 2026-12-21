"""Admin integrations API."""

from __future__ import annotations

import io
import json
import os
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
    circuit_closed_fields,
    enterprise_sku_ok,
    get_log_export_config,
    mask_webhook_url,
    normalize_format,
    sample_export_event,
    save_log_export_config,
)
from .export_buffer import discard_spill, export_buffer_stats
from .siem_format import format_event_line

router = APIRouter(prefix="/admin/integrations", tags=["integrations"])


class LogExportBody(BaseModel):
    enabled: bool = False
    destination_type: str = Field(default="none", pattern="^(none|webhook|syslog)$")
    # The URL can carry a token: omitted, null or "" means keep the saved one (the page never
    # gets it back). Only ``clear_webhook_url`` removes it.
    webhook_url: str | None = None
    clear_webhook_url: bool = False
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


def _destination_key(cfg: dict[str, Any]) -> tuple[Any, ...]:
    """Where held events go: transport plus URL, or transport plus syslog host and port."""
    kind = str(cfg.get("destination_type") or "none")
    if kind == "syslog":
        try:
            port = int(cfg.get("syslog_port") or 514)
        except (TypeError, ValueError):
            port = -1
        return ("syslog", str(cfg.get("syslog_host") or "").strip().lower(), port)
    if kind == "webhook":
        return ("webhook", str(cfg.get("webhook_url") or "").strip())
    return (kind,)


def _public_view(cfg: dict[str, Any]) -> dict[str, Any]:
    """Config as the page may see it: never the webhook URL itself."""
    out = dict(cfg)
    url = str(out.pop("webhook_url", "") or "")
    out["webhook_url_set"] = bool(url.strip())
    out["webhook_url_masked"] = mask_webhook_url(url)
    retry_at = out.pop("circuit_retry_at", None)
    out["circuit_next_retry_at"] = None
    if out.get("circuit_state") == "open" and retry_at:
        try:
            out["circuit_next_retry_at"] = datetime.fromtimestamp(float(retry_at), timezone.utc).isoformat()
        except (TypeError, ValueError, OverflowError, OSError):
            pass
    out["format"] = normalize_format(str(out.get("format") or "json"))
    return out


@router.get("/log-export")
async def read_log_export(
    principal: Identity = Depends(require_role("admin")),
) -> dict[str, Any]:
    cfg = _public_view(await get_log_export_config())
    stats = await export_buffer_stats()
    cfg.update(stats)
    cfg["enterprise_sku"] = enterprise_sku_ok()
    cfg["queue_scope"] = _queue_scope()
    return cfg


def _queue_scope() -> str:
    """Whose waiting queue ``waiting_count`` is. Held events live on the gateway's own disk
    (volume siem_export_queue): on HA each gateway keeps its own queue, never a shared one."""
    layout = (os.getenv("SWG_LAYOUT") or "ha").strip().lower()
    return "appliance" if layout in ("standard", "lite") else "per_gateway"


@router.put("/log-export")
async def write_log_export(
    body: LogExportBody,
    request: Request = None,
    principal: Identity = Depends(require_role("admin")),
) -> dict[str, Any]:
    new_url = (body.webhook_url or "").strip()
    if body.clear_webhook_url and new_url:
        raise HTTPException(status_code=400, detail="send either webhook_url or clear_webhook_url, not both")
    payload = body.model_dump(exclude={"webhook_url", "clear_webhook_url"})
    payload["format"] = normalize_format(payload.get("format"))
    current = await get_log_export_config()
    stored_url = str(current.get("webhook_url") or "").strip()
    if body.clear_webhook_url:
        payload["webhook_url"] = ""
        url_change = "cleared"
        effective_url = ""
    elif new_url and new_url != stored_url:
        payload["webhook_url"] = new_url
        url_change = "replaced" if stored_url else "set"
        effective_url = new_url
    else:
        url_change = "kept"
        effective_url = stored_url
    # Events held for the old destination must never reach a new one (round 3): a replace or
    # clear moves to a new destination generation and discards the held queue after the save.
    # Any change of where events go (URL set/replaced/cleared, webhook <-> syslog, syslog host or
    # port) discards what was held for the old destination.
    discard_held = _destination_key(current) != _destination_key({**payload, "webhook_url": effective_url})
    if discard_held:
        payload["destination_epoch"] = int(current.get("destination_epoch") or 0) + 1
    # An operator Save resumes paused forwarding now (OPS-01); a still-broken SIEM re-opens it.
    payload.update(circuit_closed_fields())
    started = {
        "enabled": body.enabled,
        "destination_type": body.destination_type,
        "webhook_host": _webhook_host(effective_url),
        "webhook_destination": mask_webhook_url(effective_url),
        "webhook_url_change": url_change,
        "syslog_host": body.syslog_host.strip(),
        "syslog_port": body.syslog_port,
        "format": payload["format"],
        "include_investigation_cases": body.include_investigation_cases,
        "include_notifications": body.include_notifications,
    }

    async def perform() -> dict[str, Any]:
        try:
            saved_cfg = await save_log_export_config(payload)
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return {**saved_cfg, "held_discarded": await discard_spill() if discard_held else 0}

    saved = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        action="siem_destination_set",
        started_details=started,
        perform=perform,
        completed_details=lambda s: {**started, "held_discarded": int(s.get("held_discarded") or 0)},
    )
    saved = _public_view(saved)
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
        if ok:
            # Same send as real forwarding: a success resumes paused forwarding (OPS-01).
            await save_log_export_config(circuit_closed_fields())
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

        from ..workers.siem_forwarder import send_test_events

        # Webhook always sends JSON (CEF/LEEF is syslog only): preview what really goes out.
        json_preview = json.dumps(event, separators=(",", ":"))[:400]
        # Same URL resolution and encoder as real forwarding (one JSON event, then a gzip batch),
        # but a failure never spills, dead-letters or pauses forwarding (OPS-03 / OPS-04).
        try:
            # trust_env=False: no proxy tunnel, which would drop the pinned TLS name (round 4).
            async with httpx.AsyncClient(trust_env=False) as client:
                result = await send_test_events(client, event)
        except Exception as exc:  # noqa: BLE001
            return {
                "status": "not_sent",
                "message": f"not sent: {exc}",
                "sample": event,
                "line_preview": json_preview,
                "honesty": cfg.get("honesty"),
            }
        checks = result.get("checks") or []
        last_code = checks[-1].get("status_code") if checks else None
        if result.get("ok"):
            return {
                "status": "ok",
                "status_code": last_code,
                "message": "Test sent · your SIEM answered HTTP 2xx to one JSON event and to a gzip batch",
                "wire_format": "json",
                "checks": checks,
                "sample": event,
                "line_preview": json_preview,
                "honesty": cfg.get("honesty"),
            }
        return {
            "status": "not_sent",
            "status_code": last_code,
            "message": f"not sent: {result.get('error') or 'delivery failed'}",
            "wire_format": "json",
            "checks": checks,
            "sample": event,
            "line_preview": json_preview,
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
    principal: Identity = Depends(require_role("admin")),
) -> StreamingResponse:
    """Platform diagnostics only — no browsing history by default.

    W4-H: superadmin/admin; secrets removed by the existing redactor.
    """
    _ = principal
    if not body.consent:
        raise HTTPException(status_code=400, detail="consent required")
    from .support_bundle import build_support_bundle_bytes

    raw = build_support_bundle_bytes()
    return StreamingResponse(
        io.BytesIO(raw),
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
