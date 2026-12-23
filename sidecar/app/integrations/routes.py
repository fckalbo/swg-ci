"""Admin integrations API."""

from __future__ import annotations

import asyncio
import io
import json
import os
import secrets
import time
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, field_validator, model_validator

from ..admin_audit_chain import guarded_admin_change, record_admin_change
from ..auth import Identity
from ..modules import require_module
from ..rbac import require_role
from .log_export import (
    EXPORTER_STATUS_KEY,
    SIEM_TEST_REQ_KEY,
    SIEM_TEST_RES_PREFIX,
    circuit_closed_fields,
    enterprise_sku_ok,
    export_path_from_heartbeat,
    get_log_export_config,
    get_stored_log_export_row,
    mask_webhook_url,
    normalize_format,
    sample_export_event,
    save_log_export_config,
    seal_secret,
    syslog_transport_of,
    webhook_url_of,
)
from .export_buffer import discard_spill, export_buffer_stats
from .siem_tls import pem_fingerprint, refused_key_reason

router = APIRouter(prefix="/admin/integrations", tags=["integrations"])


def _refuse_skip_keys(value: Any) -> None:
    """R3 / §13.7: a key that asks to skip verification, in any form and at any depth, is a 422."""
    if isinstance(value, dict):
        for key, inner in value.items():
            reason = refused_key_reason(key)
            if reason:
                raise ValueError(reason)
            _refuse_skip_keys(inner)
    elif isinstance(value, list):
        for inner in value:
            _refuse_skip_keys(inner)


def _query_key_reason(query: str) -> str | None:
    """The first refused key of a raw query string, split on & and = before decoding (§13.7)."""
    for part in (query or "").split("&"):
        if not part:
            continue
        reason = refused_key_reason(part.split("=", 1)[0])
        if reason:
            return reason
    return None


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
    # W9-1 (design §1-§5, §14.1). None means "not sent": the PUT resolves it from the stored row.
    syslog_transport: str | None = Field(default=None, pattern="^(tls|udp)$")
    syslog_ca_pem: str | None = Field(default=None, max_length=65536)
    clear_syslog_ca: bool = False
    syslog_client_cert_pem: str | None = Field(default=None, max_length=65536)
    syslog_client_key_pem: str | None = Field(default=None, max_length=65536)
    clear_syslog_client_cert: bool = False
    syslog_hostname: str | None = None
    privacy_user_code: bool | None = None
    privacy_no_url_path: bool | None = None
    privacy_blocks_only: bool | None = None

    @model_validator(mode="before")
    @classmethod
    def _no_skip_verification(cls, data: Any) -> Any:
        _refuse_skip_keys(data)
        return data

    @field_validator("syslog_hostname")
    @classmethod
    def _hostname_ascii(cls, value: str | None) -> str | None:
        """Q12: RFC 5424 HOSTNAME, 1 to 255 printable US-ASCII characters."""
        if value is None:
            return None
        if not 1 <= len(value) <= 255 or any(not (0x21 <= ord(c) <= 0x7E) for c in value):
            raise ValueError("syslog_hostname must be 1 to 255 printable ASCII characters")
        return value


class ConsentBody(BaseModel):
    consent: bool = False


def _webhook_host(url: str) -> str:
    """Host of a webhook URL for the trail. The path and query can carry a token: never recorded."""
    try:
        return (urlsplit((url or "").strip()).hostname or "").lower()
    except ValueError:
        return ""


def _destination_key(cfg: dict[str, Any]) -> tuple[Any, ...]:
    """Where held events go: transport plus URL, or, for syslog, host, port, transport, CA and
    client certificate (§3): a change of any of them is a new destination."""
    kind = str(cfg.get("destination_type") or "none")
    if kind == "syslog":
        try:
            port = int(cfg.get("syslog_port") or 514)
        except (TypeError, ValueError):
            port = -1
        return (
            "syslog",
            str(cfg.get("syslog_host") or "").strip().lower(),
            port,
            syslog_transport_of(cfg),
            pem_fingerprint(cfg.get("syslog_ca_pem")),
            pem_fingerprint(cfg.get("syslog_client_cert_pem")),
        )
    if kind == "webhook":
        return ("webhook", webhook_url_of(cfg))
    return (kind,)


def _certs_of(pem: str) -> list[x509.Certificate]:
    try:
        return x509.load_pem_x509_certificates(pem.encode("utf-8"))
    except ValueError:
        return []


def _cert_view(pem: str | None) -> dict[str, Any]:
    certs = _certs_of(pem) if pem else []
    if not certs:
        return {}
    return {"subject": certs[0].subject.rfc4514_string(), "not_after": certs[0].not_valid_after_utc.isoformat()}


def _check_ca_pem(pem: str) -> None:
    """§2: one CA or a bundle; every certificate must be a CA. Otherwise 422."""
    certs = _certs_of(pem)
    if not certs:
        raise HTTPException(status_code=422, detail="syslog_ca_pem holds no certificate")
    for cert in certs:
        try:
            ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        except x509.ExtensionNotFound:
            ca = False
        if not ca:
            raise HTTPException(status_code=422, detail="syslog_ca_pem holds a certificate that is not a CA")


def _check_client_pair(cert_pem: str, key_pem: str) -> None:
    """§2: the key matches the certificate and has no passphrase (not supported in v1)."""
    certs = _certs_of(cert_pem)
    if not certs:
        raise HTTPException(status_code=422, detail="syslog_client_cert_pem holds no certificate")
    try:
        key = serialization.load_pem_private_key(key_pem.encode("utf-8"), password=None)
    except TypeError:
        raise HTTPException(status_code=422, detail="syslog_client_key_pem is encrypted (passphrase keys are not supported)") from None
    except ValueError:
        raise HTTPException(status_code=422, detail="syslog_client_key_pem is not a private key") from None
    fmt = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if key.public_key().public_bytes(*fmt) != certs[0].public_key().public_bytes(*fmt):
        raise HTTPException(status_code=422, detail="syslog_client_key_pem does not match the certificate")


def _had_syslog(stored: dict[str, Any] | None) -> bool:
    """§14.1: a stored transport, or an r1.1.0 row with a syslog host and no transport."""
    if not stored:
        return False
    return bool(str(stored.get("syslog_transport") or "").strip() or str(stored.get("syslog_host") or "").strip())


# §14.1 / Q4: the privacy switches of a destination created now (GET shows them, PUT writes them).
_NEW_PRIVACY_DEFAULTS = {"privacy_user_code": True, "privacy_no_url_path": True, "privacy_blocks_only": False}


def _is_new_destination(stored: dict[str, Any] | None) -> bool:
    """§14.1 row 1: nothing stored, or ``none`` that never had a syslog destination."""
    if stored is None:
        return True
    return str(stored.get("destination_type") or "none") == "none" and not _had_syslog(stored)


def _export_path_view(cfg: dict[str, Any], raw_status: Any) -> dict[str, Any] | None:
    if not (cfg.get("enabled") and str(cfg.get("destination_type") or "none") in ("syslog", "webhook")):
        return None
    return export_path_from_heartbeat(raw_status, time.time())


def _public_view(cfg: dict[str, Any]) -> dict[str, Any]:
    """Config as the page may see it: never the webhook URL, a PEM, a key or a secret."""
    out = dict(cfg)
    url = webhook_url_of(out)
    out.pop("webhook_url", None)
    out["webhook_url_set"] = bool(url.strip())
    out["webhook_url_masked"] = mask_webhook_url(url)
    out["not_encrypted"] = url.strip().lower().startswith("http://")
    retry_at = out.pop("circuit_retry_at", None)
    out["circuit_next_retry_at"] = None
    if out.get("circuit_state") == "open" and retry_at:
        try:
            out["circuit_next_retry_at"] = datetime.fromtimestamp(float(retry_at), timezone.utc).isoformat()
        except (TypeError, ValueError, OverflowError, OSError):
            pass
    out["format"] = normalize_format(str(out.get("format") or "json"))
    ca_pem = out.pop("syslog_ca_pem", None) or ""
    client_pem = out.pop("syslog_client_cert_pem", None) or ""
    key_set = bool(out.pop("syslog_client_key_enc", None))
    out.pop("privacy_secret_enc", None)
    chosen = bool(out.pop("privacy_chosen", False))
    # R3 item 1: what a Save would create, never a synthesised udp + privacy off for a destination
    # that does not exist yet (§14.1). A stored transport, or an r1.1.0 syslog row (udp), reads as
    # stored; otherwise TLS is the proposal and the page says so.
    new_dest = _is_new_destination(out)  # before the view fills syslog_transport in
    if str(out.get("syslog_transport") or "").strip():
        transport, proposed = syslog_transport_of(out), False
    elif _had_syslog(out):
        transport, proposed = "udp", False
    else:
        transport, proposed = "tls", True
    out["syslog_transport"] = transport
    out["syslog_transport_proposed"] = proposed
    out["may_lose_events"] = str(out.get("destination_type") or "") == "syslog" and transport == "udp"
    out["syslog_trust"] = "custom_ca" if ca_pem else "system_store"
    out["syslog_ca_fingerprint_sha256"] = pem_fingerprint(ca_pem)
    out["syslog_ca_subject"] = _cert_view(ca_pem).get("subject", "")
    out["syslog_client_cert_fingerprint_sha256"] = pem_fingerprint(client_pem)
    out["syslog_client_cert_not_after"] = _cert_view(client_pem).get("not_after")
    out["syslog_client_key_set"] = key_set
    for key in ("privacy_user_code", "privacy_no_url_path", "privacy_blocks_only"):
        out[key] = _NEW_PRIVACY_DEFAULTS[key] if new_dest else bool(out.get(key))
    out["privacy_upgrade_notice"] = str(out.get("destination_type") or "none") in ("syslog", "webhook") and not chosen
    out["syslog_hostname"] = str(out.get("syslog_hostname") or "amastan")
    return out


@router.get("/log-export")
async def read_log_export(
    principal: Identity = Depends(require_role("admin")),
) -> dict[str, Any]:
    raw = await get_log_export_config()
    cfg = _public_view(raw)
    stats = await export_buffer_stats()
    cfg.update(stats)
    cfg["enterprise_sku"] = enterprise_sku_ok()
    cfg["queue_scope"] = _queue_scope()
    cfg["export_path"] = _export_path_view(raw, await _read_exporter_status())
    return cfg


async def _read_exporter_status() -> Any:
    """The exporter heartbeat as stored, or an Exception (unreadable: never shown as ready)."""
    try:
        from .. import database

        r = database.redis_client
        if r is None:
            return RuntimeError("redis not available")
        return await r.get(EXPORTER_STATUS_KEY)
    except Exception as exc:  # noqa: BLE001 - the view names it, never green
        return exc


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
    if request is not None:
        reason = _query_key_reason(request.scope.get("query_string", b"").decode("latin-1"))
        if reason:
            raise HTTPException(status_code=422, detail={"error": reason})
    new_url = (body.webhook_url or "").strip()
    if body.clear_webhook_url and new_url:
        raise HTTPException(status_code=400, detail="send either webhook_url or clear_webhook_url, not both")
    if new_url:
        reason = _query_key_reason(urlsplit(new_url).query)
        if reason:
            raise HTTPException(status_code=422, detail={"error": reason, "field": "webhook_url"})
    ca_pem = (body.syslog_ca_pem or "").strip()
    if body.clear_syslog_ca and ca_pem:
        raise HTTPException(status_code=400, detail="send either syslog_ca_pem or clear_syslog_ca, not both")
    cert_pem = (body.syslog_client_cert_pem or "").strip()
    key_pem = (body.syslog_client_key_pem or "").strip()
    if body.clear_syslog_client_cert and (cert_pem or key_pem):
        raise HTTPException(status_code=400, detail="send either the client certificate or clear_syslog_client_cert, not both")
    if bool(cert_pem) != bool(key_pem):
        raise HTTPException(status_code=422, detail="the client certificate and its key are sent together")
    if ca_pem:
        _check_ca_pem(ca_pem)
    if cert_pem:
        _check_client_pair(cert_pem, key_pem)
    try:
        stored = await get_stored_log_export_row()
    except Exception as exc:  # noqa: BLE001 - an outage must not read as a new destination
        raise HTTPException(status_code=503, detail="log export config cannot be read") from exc
    payload = body.model_dump(
        exclude={
            "webhook_url", "clear_webhook_url", "syslog_ca_pem", "clear_syslog_ca",
            "syslog_client_cert_pem", "syslog_client_key_pem", "clear_syslog_client_cert",
            "syslog_transport", "syslog_hostname",
            "privacy_user_code", "privacy_no_url_path", "privacy_blocks_only",
        }
    )
    payload["format"] = normalize_format(payload.get("format"))
    current = await get_log_export_config()
    stored_url = webhook_url_of(current)
    if body.clear_webhook_url:
        effective_url = ""
        url_change = "cleared"
    elif new_url and new_url != stored_url:
        effective_url = new_url
        url_change = "replaced" if stored_url else "set"
    else:
        effective_url = stored_url
        url_change = "kept"
    # Q6: the URL is stored encrypted; a clear legacy value is re-sealed at this save.
    payload["webhook_url"] = seal_secret(effective_url, "webhook_url")
    # §14.1: transport. A PUT never removes a stored transport unless its body sets one.
    new_dest = _is_new_destination(stored)
    if body.syslog_transport is not None:
        payload["syslog_transport"] = body.syslog_transport
    elif str((stored or {}).get("syslog_transport") or "").strip():
        payload["syslog_transport"] = syslog_transport_of(stored or {})
    elif _had_syslog(stored):
        payload["syslog_transport"] = "udp"
    elif body.destination_type == "syslog":
        payload["syslog_transport"] = "tls"
    # §14.1: privacy switches. A new destination gets user code + no path ON, blocks only OFF;
    # an existing one keeps its stored values (missing ones written OFF).
    sent = {
        "privacy_user_code": body.privacy_user_code,
        "privacy_no_url_path": body.privacy_no_url_path,
        "privacy_blocks_only": body.privacy_blocks_only,
    }
    for key, value in sent.items():
        if value is not None:
            payload[key] = bool(value)
        elif new_dest:
            payload[key] = _NEW_PRIVACY_DEFAULTS[key]
        else:
            payload[key] = bool((stored or {}).get(key))
    if new_dest or all(v is not None for v in sent.values()):
        payload["privacy_chosen"] = True
    if body.syslog_hostname is not None:
        payload["syslog_hostname"] = body.syslog_hostname
    # §2: CA (public, stored in clear) and client certificate (key sealed, write-only).
    if body.clear_syslog_ca:
        payload["syslog_ca_pem"] = ""
    elif ca_pem:
        payload["syslog_ca_pem"] = ca_pem + "\n"
    stored_cert = str(current.get("syslog_client_cert_pem") or "")
    if body.clear_syslog_client_cert:
        payload["syslog_client_cert_pem"] = ""
        payload["syslog_client_key_enc"] = ""
        client_cert_change = "cleared"
    elif cert_pem:
        payload["syslog_client_cert_pem"] = cert_pem + "\n"
        payload["syslog_client_key_enc"] = seal_secret(key_pem + "\n", "client_key")
        client_cert_change = "replaced" if stored_cert else "set"
    else:
        client_cert_change = "kept"
    after = {**current, **payload, "webhook_url": effective_url}
    # Events held for the old destination must never reach a new one (round 3): any change of
    # where events go discards what was held and moves to a new destination generation, with a
    # new privacy secret (codes are unlinkable across destinations, §4).
    discard_held = _destination_key(current) != _destination_key(after)
    if discard_held:
        payload["destination_epoch"] = int(current.get("destination_epoch") or 0) + 1
    if discard_held or not str(current.get("privacy_secret_enc") or ""):
        payload["privacy_secret_enc"] = seal_secret(secrets.token_bytes(32).hex(), "privacy_key")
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
        "syslog_transport": payload.get("syslog_transport") or syslog_transport_of(current),
        "syslog_ca_fingerprint_sha256": pem_fingerprint(after.get("syslog_ca_pem")),
        "syslog_client_cert_fingerprint_sha256": pem_fingerprint(after.get("syslog_client_cert_pem")),
        "client_cert_change": client_cert_change,
        "privacy_user_code": payload["privacy_user_code"],
        "privacy_no_url_path": payload["privacy_no_url_path"],
        "privacy_blocks_only": payload["privacy_blocks_only"],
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
    """§12.3 / §13.6: the sidecar never sends. It hands ``{id, at}`` to the exporter through Redis
    and returns the exporter's result (destination from the stored config only, privacy applied)."""
    _ = principal
    cfg = await get_log_export_config()
    if not cfg.get("enabled"):
        return {
            "status": "skipped",
            "message": "Log export disabled",
            "sample": sample_export_event(),
            "honesty": cfg.get("honesty"),
        }
    from .. import database

    r = database.redis_client
    rid = uuid.uuid4().hex
    unavailable = {
        "status": "not_sent",
        "error": "exporter_unavailable",
        "message": "not sent: the export path is down (the SIEM exporter did not answer)",
        "honesty": cfg.get("honesty"),
    }
    if r is None:
        return unavailable
    try:
        await r.lpush(SIEM_TEST_REQ_KEY, json.dumps({"id": rid, "at": time.time()}))
    except Exception:  # noqa: BLE001 - Redis down: the exporter cannot be asked
        return unavailable
    timeout = float(os.getenv("SIEM_EXPORTER_TEST_TIMEOUT_SEC", "15"))
    deadline = time.monotonic() + max(0.0, timeout)
    while True:
        try:
            raw = await r.get(f"{SIEM_TEST_RES_PREFIX}{rid}")
        except Exception:  # noqa: BLE001
            raw = None
        if raw:
            try:
                result = json.loads(raw)
            except (TypeError, ValueError):
                result = None
            if isinstance(result, dict):
                return {**result, "honesty": cfg.get("honesty")}
        if time.monotonic() >= deadline:
            return unavailable
        await asyncio.sleep(0.1)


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
