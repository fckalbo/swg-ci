"""DLP HTTP ingress — fast-path classify + slow-path Redis offload."""

from __future__ import annotations

import logging
import time
from collections.abc import AsyncIterator
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from ..admin_audit_chain import guarded_admin_change
from ..appliance_setup import enforce_appliance_configured
from .. import config
from ..auth import Identity
from ..licensing.guard import require_feature
from ..licensing.schema import Feature, LicenseContext
from ..licensing.store import get_active_lic_id
from ..rbac import require_role
from ..dlp.body import open_request_body_stream, read_fast_path_stream
from ..dlp.classifier_io import parse_dlp_chunk_json
from ..dlp.custom_rules import (
    create_rule,
    delete_rule,
    list_rules,
    update_rule,
    validate_regex_pattern,
)
from ..dlp.metrics import refresh_queue_backpressure_gauge
from ..dlp.queue import (
    MAX_FILE_SPOOL_SIZE,
    DlpSpoolTooLargeError,
    enqueue_dlp_job,
    new_correlation_id,
    spool_stream_for_job,
)
from ..dlp.edge_ai import scan_stream_for_dlp
from ..dlp.scanner import DlpLicenseFault
from ..dlp.verdict import masked_samples_from_match, settle_dlp_event
from ..modules import require_module

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/v1/admin/dlp",
    tags=["dlp"],
    dependencies=[require_module("dlp")],
)


class CustomRuleBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    regex_pattern: str = Field(..., min_length=1, max_length=2048)
    risk_level: str = Field(default="high", pattern="^(?i)(critical|high|medium|low)$")
    description: str | None = Field(default=None, max_length=512)
    is_active: bool = True


class CustomRulePatchBody(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    regex_pattern: str | None = Field(default=None, min_length=1, max_length=2048)
    risk_level: str | None = Field(default=None, pattern="^(?i)(critical|high|medium|low)$")
    description: str | None = Field(default=None, max_length=512)
    is_active: bool | None = None


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


def _license_fault_to_http(exc: DlpLicenseFault) -> HTTPException:
    return HTTPException(status_code=exc.status_code, detail=exc.to_dict())


def _sentinel_headers(
    *,
    dlp_state: str,
    correlation_id: str,
    signature_id: str | None = None,
) -> dict[str, str]:
    headers = {
        "X-SWG-DLP": dlp_state,
        "X-SWG-DLP-Correlation-Id": correlation_id,
    }
    if signature_id:
        headers["X-SWG-DLP-Signature"] = signature_id
    return headers


async def _bytes_stream(data: bytes) -> AsyncIterator[bytes]:
    if data:
        yield data


async def _chain_streams(first: bytes, rest: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
    if first:
        yield first
    async for chunk in rest:
        if chunk:
            yield chunk


@router.post("/classify")
async def classify_dlp_upload(
    request: Request,
    principal: Identity = Depends(require_role("policy_editor")),
    lic_ctx: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> Any:
    """Scan uploaded content via DLP fast path (≤2 MiB) or enqueue slow-path job."""
    await enforce_appliance_configured()
    if not config.DLP_ENABLED:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="DLP disabled")

    tid = _tenant(principal)
    correlation_id = new_correlation_id()
    stream, declared_len, filename = await open_request_body_stream(request)
    max_sync = config.DLP_SYNC_MAX_BYTES
    max_spool = MAX_FILE_SPOOL_SIZE
    client_ip = request.client.host if request.client else None

    if declared_len is not None and declared_len > max_spool:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Upload exceeds DLP spool limit of {max_spool} bytes",
        )

    if declared_len is not None and declared_len > max_sync:
        try:
            spool_ref, total, spool_backend = await spool_stream_for_job(
                stream, tenant_id=tid, correlation_id=correlation_id
            )
        except DlpSpoolTooLargeError as exc:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=str(exc),
            ) from exc
        await enqueue_dlp_job(
            tenant_id=tid,
            correlation_id=correlation_id,
            spool_key=spool_ref if spool_backend == "redis" else "",
            spool_path=spool_ref if spool_backend == "ai_tmpfs" else "",
            spool_backend=spool_backend,
            content_length=total,
            user_id=principal.user_id,
            filename=filename,
            dest_host=request.headers.get("host"),
        )
        await refresh_queue_backpressure_gauge()
        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content={
                "status": "pending",
                "correlation_id": correlation_id,
                "tenant_id": tid,
                "content_length": total,
                "scan_path": "async",
            },
            headers=_sentinel_headers(dlp_state="PENDING", correlation_id=correlation_id),
        )

    body, remainder = await read_fast_path_stream(stream, max_sync_bytes=max_sync)

    content_type = (request.headers.get("content-type") or "").lower()
    if "application/json" in content_type and body:
        chunk_meta = parse_dlp_chunk_json(body)
        if chunk_meta.get("verdict") == "error":
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content=chunk_meta,
                headers=_sentinel_headers(dlp_state="ERROR", correlation_id=correlation_id),
            )

    if remainder is not None:
        try:
            spool_ref, tail_bytes, spool_backend = await spool_stream_for_job(
                _chain_streams(body, remainder),
                tenant_id=tid,
                correlation_id=correlation_id,
            )
        except DlpSpoolTooLargeError as exc:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=str(exc),
            ) from exc
        total = len(body) + tail_bytes
        await enqueue_dlp_job(
            tenant_id=tid,
            correlation_id=correlation_id,
            spool_key=spool_ref if spool_backend == "redis" else "",
            spool_path=spool_ref if spool_backend == "ai_tmpfs" else "",
            spool_backend=spool_backend,
            content_length=total,
            user_id=principal.user_id,
            filename=filename,
            dest_host=request.headers.get("host"),
        )
        await refresh_queue_backpressure_gauge()
        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content={
                "status": "pending",
                "correlation_id": correlation_id,
                "tenant_id": tid,
                "content_length": total,
                "scan_path": "async",
            },
            headers=_sentinel_headers(dlp_state="PENDING", correlation_id=correlation_id),
        )

    t0 = time.perf_counter()
    try:
        result = await scan_stream_for_dlp(
            _bytes_stream(body),
            tid,
            correlation_id=correlation_id,
            filename=filename,
            dest_host=request.headers.get("host"),
        )
    except DlpLicenseFault as exc:
        raise _license_fault_to_http(exc) from exc

    scan_ms = int((time.perf_counter() - t0) * 1000)
    lic_id = (lic_ctx.payload.lic_id if lic_ctx.payload else None) or await get_active_lic_id() or "open-core"

    if result.get("verdict") == "BLOCK":
        match = result.get("match") or {}
        signature_id = str(result.get("signature_id") or match.get("signature_id") or "")
        await settle_dlp_event(
            correlation_id=correlation_id,
            tenant_id=tid,
            lic_id=lic_id,
            user_id=principal.user_id,
            channel="web",
            verdict="BLOCK",
            triggered_rule=signature_id or None,
            risk_action="block",
            filename_meta=filename,
            dest_host=request.headers.get("host"),
            content_length=len(body),
            match_count=1,
            masked_samples=masked_samples_from_match(str(match.get("matched_text") or "")),
            scan_duration_ms=scan_ms,
            scan_path="sync",
            client_ip=client_ip,
        )
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={
                "verdict": "BLOCK",
                "tenant_id": tid,
                "correlation_id": correlation_id,
                "signature_id": signature_id,
                "scan_path": "sync",
                "scan_duration_ms": scan_ms,
                "match": match,
            },
            headers=_sentinel_headers(
                dlp_state="BLOCK_VIOLATION",
                correlation_id=correlation_id,
                signature_id=signature_id or None,
            ),
        )

    await settle_dlp_event(
        correlation_id=correlation_id,
        tenant_id=tid,
        lic_id=lic_id,
        user_id=principal.user_id,
        channel="web",
        verdict="ALLOW",
        risk_action="log",
        filename_meta=filename,
        dest_host=request.headers.get("host"),
        content_length=len(body),
        match_count=0,
        scan_duration_ms=scan_ms,
        scan_path="sync",
        client_ip=client_ip,
    )
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content={
            "verdict": "ALLOW",
            "tenant_id": tid,
            "correlation_id": correlation_id,
            "scan_path": "sync",
            "scan_duration_ms": scan_ms,
        },
        headers=_sentinel_headers(dlp_state="ALLOW", correlation_id=correlation_id),
    )


@router.get("/rules")
async def list_custom_dlp_rules(
    principal: Identity = Depends(require_role("auditor")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> dict[str, Any]:
    """Return tenant-scoped custom DLP regex rules."""
    tid = _tenant(principal)
    rules = await list_rules(tid)
    return {"tenant_id": tid, "rules": rules, "count": len(rules)}


@router.post("/rules")
async def create_custom_dlp_rule(
    body: CustomRuleBody,
    request: Request = None,
    principal: Identity = Depends(require_role("policy_editor")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> dict[str, Any]:
    """Create a tenant custom regex rule after compile validation."""
    tid = _tenant(principal)
    try:
        validate_regex_pattern(body.regex_pattern)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    started = {"name": body.name, "risk_level": body.risk_level}

    async def perform() -> dict[str, Any]:
        try:
            return await create_rule(
                tenant_id=tid,
                name=body.name,
                regex_pattern=body.regex_pattern,
                risk_level=body.risk_level,
                description=body.description,
                is_active=body.is_active,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc

    rule = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tid,
        action="dlp_rule_create",
        started_details=started,
        perform=perform,
        completed_details=lambda saved: {
            "rule_id": saved.get("id") if isinstance(saved, dict) else None,
            "name": (saved or {}).get("name") if isinstance(saved, dict) else body.name,
            **started,
        },
    )
    return {"tenant_id": tid, "rule": rule}


@router.put("/rules/{rule_id}")
async def update_custom_dlp_rule(
    rule_id: str,
    body: CustomRulePatchBody,
    request: Request = None,
    principal: Identity = Depends(require_role("policy_editor")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> dict[str, Any]:
    tid = _tenant(principal)
    started = {"rule_id": rule_id}
    if body.name is not None:
        started["name"] = body.name
    if body.risk_level is not None:
        started["risk_level"] = body.risk_level
    if body.is_active is not None:
        started["is_active"] = body.is_active

    async def perform() -> dict[str, Any]:
        try:
            if body.regex_pattern is not None:
                validate_regex_pattern(body.regex_pattern)
            rule = await update_rule(
                tenant_id=tid,
                rule_id=rule_id,
                name=body.name,
                regex_pattern=body.regex_pattern,
                risk_level=body.risk_level,
                description=body.description,
                is_active=body.is_active,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
        if rule is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found")
        return rule

    rule = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tid,
        action="dlp_rule_update",
        started_details=started,
        perform=perform,
        completed_details=lambda saved: {
            "rule_id": rule_id,
            "name": (saved or {}).get("name") if isinstance(saved, dict) else started.get("name"),
            **started,
        },
    )
    return {"tenant_id": tid, "rule": rule}


@router.delete("/rules/{rule_id}")
async def delete_custom_dlp_rule(
    rule_id: str,
    request: Request = None,
    principal: Identity = Depends(require_role("policy_editor")),
    _lic: LicenseContext = Depends(require_feature(Feature.DLP_SCANNING)),
) -> dict[str, Any]:
    tid = _tenant(principal)
    started = {"rule_id": rule_id}

    async def perform() -> bool:
        try:
            deleted = await delete_rule(tenant_id=tid, rule_id=rule_id)
        except RuntimeError as exc:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
        if not deleted:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found")
        return deleted

    await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tid,
        action="dlp_rule_delete",
        started_details=started,
        perform=perform,
        completed_details=lambda _ok: started,
    )
    return {"tenant_id": tid, "rule_id": rule_id, "deleted": True}
