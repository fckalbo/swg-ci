"""Admin APIs for investigation cases + M2 honesty stubs (phish/webhooks)."""

from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from pydantic import BaseModel, Field, field_validator

from .. import config
from ..auth import Identity, require_role
from ..modules import require_module
from . import events, store

# Cases and case webhooks belong to the onestory module: 409 module_off when it is off.
router = APIRouter(prefix="/api/v1", tags=["cases-m2"], dependencies=[require_module("onestory")])


class CasePatchBody(BaseModel):
    status: str | None = Field(default=None, max_length=32)
    person: str | None = Field(default=None, max_length=256)
    # A37: required for false_positive (the console's "Mark false alarm"); stored with the case and
    # written to the admin trail. Same limit as the SOAR case action's reason.
    reason: str | None = Field(default=None, max_length=512)


class SeedEventBody(BaseModel):
    """Lab/operator seed — emits onto amastan:events (correlator upserts)."""

    kind: str = Field(default="lab.seed", max_length=64)
    trace_id: str | None = Field(default=None, max_length=64)
    person: str | None = Field(default=None, max_length=256)
    device_id: str | None = Field(default=None, max_length=128)
    hostname: str | None = Field(default=None, max_length=255)
    site: str | None = Field(default=None, max_length=128)
    host: str | None = Field(default=None, max_length=253)
    qname: str | None = Field(default=None, max_length=253)
    sha256: str | None = Field(default=None, max_length=64)
    signature: str | None = Field(default=None, max_length=256)
    verdict: str | None = Field(default=None, max_length=32)
    summary: str | None = Field(default=None, max_length=512)
    # PR21 email_refs seed fields (email.link / lab.email_link)
    message_id: str | None = Field(default=None, max_length=256)
    mail_from: str | None = Field(default=None, max_length=256)
    subject: str | None = Field(default=None, max_length=512)
    link_url: str | None = Field(default=None, max_length=2048)

    @field_validator("person", mode="before")
    @classmethod
    def _person_domain_user(cls, v: Any) -> Any:
        return store.normalize_person(v) if v is not None else v


@router.get("/cases")
async def list_investigation_cases(
    principal: Identity = Depends(require_role("soc_reader")),
    limit: int = Query(50, ge=1, le=200),
    status_filter: str | None = Query(default=None, alias="status"),
    person: str | None = Query(
        default=None,
        max_length=256,
        description="Filter by person / UPN (canonical principal)",
    ),
):
    """List One-story investigation cases (≠ DLP dlp_cases workflow)."""
    _ = principal
    tenant = (principal.tenant_id or "global").strip() or "global"
    docs = await store.list_cases(
        tenant_id=tenant, limit=limit, status=status_filter, person=person
    )
    items = [store.serialize_case(d) for d in docs]
    return {
        "items": items,
        "count": len(items),
        "person_filter": store.person_principal(person) if person else None,
        "ff_correlator_enabled": bool(config.FF_CORRELATOR_ENABLED),
        "honesty": (
            "Cases auto-open on significant events when a directory principal is known "
            "(dlp/block/rbi/email/av). Per-source strip is populated|empty|not_configured. "
            "Not EDR / not SIEM / not CRM."
        ),
    }


@router.get("/cases/{case_id}")
async def get_investigation_case(
    case_id: str,
    principal: Identity = Depends(require_role("soc_reader")),
):
    """PR18: detail includes read-only DLP workflow + RBI soft joins (no second case store)."""
    from . import hydrate

    tenant = (principal.tenant_id or "global").strip() or "global"
    doc = await store.get_case(case_id, tenant_id=tenant)
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="case_not_found")
    return {"case": await hydrate.hydrate_case_detail(doc)}


@router.post("/cases/{case_id}/export")
async def export_investigation_case(
    case_id: str,
    principal: Identity = Depends(require_role("admin")),
):
    """PR13 / A37 — answers the single-case evidence ZIP itself (hashes/timeline). Not SIEM / not HSM.

    The check value (SHA-256 of the ZIP) is in ``X-Amastan-Check-Value``; it is not a signature.
    """
    from . import case_export

    tenant = (principal.tenant_id or "global").strip() or "global"
    try:
        bundle = await case_export.build_case_bundle(
            case_id=case_id,
            tenant_id=tenant,
            created_by=str(principal.user_id or "admin"),
        )
    except LookupError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="case_not_found") from None
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"export_failed:{exc}") from exc
    return Response(
        content=bundle["zip_bytes"],
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{bundle["filename"]}"',
            "X-Amastan-Check-Value": bundle["check_value"],
            "X-Amastan-Check-Alg": bundle["check_alg"],
        },
    )


@router.patch("/cases/{case_id}")
async def patch_investigation_case(
    case_id: str,
    body: CasePatchBody,
    request: Request,
    principal: Identity = Depends(require_role("admin_or_soc")),
):
    """Operator status/person only — timeline remains correlator-owned.

    A37: a status change writes an admin-trail row before the case is touched (trail down: 503, no
    change). ``false_positive`` needs a ``reason`` (422 without one) and works without SOAR.
    """
    from .. import database
    from ..admin_audit_chain import guarded_admin_change

    tenant = (principal.tenant_id or "global").strip() or "global"
    doc = await store.get_case(case_id, tenant_id=tenant)
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="case_not_found")
    coll = database.investigation_cases_collection
    if coll is None:
        raise HTTPException(status_code=503, detail="mongo_unavailable")
    prev_status = str(doc.get("status") or "").strip().lower()
    reason = (body.reason or "").strip()
    operator = str(principal.user_id or "operator")
    fields: dict[str, Any] = {}
    if body.status is not None:
        st = body.status.strip().lower()
        if st not in store.CASE_STATUSES:
            raise HTTPException(status_code=422, detail=f"status must be one of {sorted(store.CASE_STATUSES)}")
        if st == "false_positive" and not reason:
            raise HTTPException(status_code=422, detail="reason_required")
        fields["status"] = st
        if st == "false_positive":
            # Same fields the SOAR case action writes.
            fields["false_alarm_reason"] = reason
            fields["false_alarm_by"] = operator[:128]
    if body.person is not None:
        fields["person"] = body.person.strip() or None
    if fields:
        from datetime import UTC, datetime

        fields["updated_at"] = datetime.now(UTC)

        async def perform() -> None:
            await coll.update_one({"_id": doc["_id"]}, {"$set": fields})

        if "status" in fields:
            await guarded_admin_change(
                request,
                user_id=principal.user_id,
                tenant_id=tenant,
                action="case_status_change",
                started_details={
                    "tenant_id": tenant,
                    "case_id": str(doc["_id"]),
                    "from_status": prev_status or "open",
                    "to_status": fields["status"],
                    **({"reason": reason} if reason else {}),
                },
                perform=perform,
            )
        else:
            await perform()
    fresh = await store.get_case(case_id, tenant_id=tenant)
    case = store.serialize_case(fresh)
    # PR26: escalate notify when status moves to investigating
    new_status = str((case or {}).get("status") or "").strip().lower()
    if new_status == "investigating" and prev_status != "investigating":
        try:
            from ..webhooks import notify as webhook_notify

            await webhook_notify.dispatch_safe("case.escalated", case)
        except Exception:
            pass
    return {"case": case}


@router.post("/cases/seed")
async def seed_case_event(
    body: SeedEventBody,
    principal: Identity = Depends(require_role("admin")),
):
    """Emit a lab event so the correlator creates/updates a case (requires FF_CORRELATOR_ENABLED)."""
    _ = principal
    if not config.FF_CORRELATOR_ENABLED:
        raise HTTPException(status_code=503, detail="correlator_disabled")
    tenant = (principal.tenant_id or "global").strip() or "global"
    site = body.site or getattr(config, "CASE_ASSEMBLY_SITE_ID", None)
    extra: dict[str, Any] = {}
    if body.message_id:
        extra["message_id"] = body.message_id
    if body.mail_from:
        extra["mail_from"] = body.mail_from
    if body.subject:
        extra["subject"] = body.subject
    if body.link_url:
        extra["link_url"] = body.link_url
    tid = await events.emit_event(
        kind=body.kind,
        tenant_id=tenant,
        trace_id=body.trace_id,
        person=body.person,
        device_id=body.device_id,
        hostname=body.hostname,
        site=site,
        host=body.host,
        qname=body.qname or body.host,
        sha256=body.sha256,
        signature=body.signature,
        verdict=body.verdict,
        summary=body.summary or "operator seed",
        source_type="seed",
        extra=extra or None,
    )
    if not tid:
        raise HTTPException(status_code=503, detail="emit_failed")
    # Lab seed: immediate upsert so CLI smoke is sync (stream consumer also upserts)
    evt: dict[str, Any] = {
        "kind": body.kind,
        "tenant_id": tenant,
        "trace_id": tid,
        "person": body.person,
        "device_id": body.device_id,
        "hostname": body.hostname,
        "site": site,
        "host": body.host,
        "qname": body.qname or body.host,
        "sha256": body.sha256,
        "signature": body.signature,
        "verdict": body.verdict,
        "summary": body.summary or "operator seed",
        "source_type": "seed",
        "ts": time.time(),
        "extra": extra,
        "message_id": body.message_id,
        "mail_from": body.mail_from,
        "subject": body.subject,
        "link_url": body.link_url,
    }
    await store.upsert_from_event(evt)
    from . import email_pack

    doc = await store.get_by_trace(tenant, tid)
    # Seed response uses serialize; detail hydrate available via GET /cases/{id}
    case = store.serialize_case(doc)
    out: dict[str, Any] = {
        "ok": True,
        "trace_id": tid,
        "case": case,
        "assembly": "v1-pr21" if store.is_email_event_kind(body.kind) else "v1",
    }
    if store.is_email_event_kind(body.kind):
        out["email_pack"] = await email_pack.mail_pack_status()
    return out


class WebhookNotifyBody(BaseModel):
    url: str = Field(..., min_length=8, max_length=2048)
    enabled: bool = True
    max_attempts: int | None = Field(default=None, ge=1, le=5)


@router.get("/security/webhooks/status")
async def webhooks_status(principal: Identity = Depends(require_role("auditor"))):
    """PR26 outbound notify + BG-6 inbound stub status (not a SOAR platform)."""
    _ = principal
    from ..webhooks import inbound as soar_inbound
    from ..webhooks import notify as webhook_notify

    out = await webhook_notify.status_payload()
    inbound = await soar_inbound.status_payload()
    out["inbound"] = inbound.get("inbound") or inbound
    # Keep top-level honesty as outbound; inbound has its own nested honesty.
    return out


@router.post("/security/webhooks/configure")
async def webhooks_configure(
    body: WebhookNotifyBody,
    principal: Identity = Depends(require_role("admin")),
):
    """PR26: accept outbound webhook URL (--confirm via CLI)."""
    from ..webhooks import notify as webhook_notify

    try:
        return await webhook_notify.configure(
            operator=str(getattr(principal, "user_id", None) or "operator"),
            url=body.url,
            enabled=body.enabled,
            max_attempts=body.max_attempts,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        if str(exc) == "not_configured":
            raise HTTPException(
                status_code=503,
                detail={"error": "not_configured", "honesty": webhook_notify.HONESTY},
            ) from exc
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/security/webhooks/clear")
async def webhooks_clear(principal: Identity = Depends(require_role("admin"))):
    from ..webhooks import notify as webhook_notify

    try:
        return await webhook_notify.clear(
            operator=str(getattr(principal, "user_id", None) or "operator"),
        )
    except RuntimeError as exc:
        if str(exc) == "not_configured":
            raise HTTPException(
                status_code=503,
                detail={"error": "not_configured", "honesty": webhook_notify.HONESTY},
            ) from exc
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/security/webhooks/test")
async def webhooks_test(principal: Identity = Depends(require_role("admin"))):
    from ..webhooks import notify as webhook_notify

    try:
        return await webhook_notify.test_dispatch(
            operator=str(getattr(principal, "user_id", None) or "operator"),
        )
    except RuntimeError as exc:
        if str(exc) == "not_configured":
            raise HTTPException(
                status_code=503,
                detail={"error": "not_configured", "honesty": webhook_notify.HONESTY},
            ) from exc
        raise HTTPException(status_code=503, detail=str(exc)) from exc


class InboundAcceptBody(BaseModel):
    token: str | None = Field(default=None, max_length=256)
    enabled: bool = True


class CaseActionBody(BaseModel):
    action: str = Field(..., max_length=32)
    reason: str = Field(..., min_length=1, max_length=512)


@router.post("/security/webhooks/inbound/accept")
async def webhooks_inbound_accept(
    body: InboundAcceptBody,
    principal: Identity = Depends(require_role("admin")),
):
    """BG-6: accept inbound SOAR ack token (not a SOAR platform)."""
    from ..webhooks import inbound as soar_inbound

    try:
        return await soar_inbound.accept_inbound(
            operator=str(getattr(principal, "user_id", None) or "operator"),
            token=body.token,
            enabled=body.enabled,
        )
    except RuntimeError as exc:
        if str(exc) == "not_configured":
            raise HTTPException(
                status_code=503,
                detail={"error": "not_configured", "honesty": soar_inbound.HONESTY},
            ) from exc
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/security/webhooks/inbound/clear")
async def webhooks_inbound_clear(principal: Identity = Depends(require_role("admin"))):
    from ..webhooks import inbound as soar_inbound

    return await soar_inbound.clear_inbound(
        operator=str(getattr(principal, "user_id", None) or "operator"),
    )


@router.post("/cases/{case_id}/actions")
async def case_action_stub(
    case_id: str,
    body: CaseActionBody,
    principal: Identity = Depends(require_role("admin_or_soc")),
):
    """BG-6: bounded case actions notify | false-alarm only (not playbook/ticketing)."""
    from ..webhooks import inbound as soar_inbound

    tenant = (principal.tenant_id or "global").strip() or "global"
    try:
        return await soar_inbound.case_action(
            case_id=case_id,
            action=body.action,
            operator=str(getattr(principal, "user_id", None) or "operator"),
            reason=body.reason,
            tenant_id=tenant,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail="case_not_found") from exc
    except RuntimeError as exc:
        if str(exc) == "not_configured":
            raise HTTPException(
                status_code=503,
                detail={"error": "not_configured", "honesty": soar_inbound.HONESTY},
            ) from exc
        raise HTTPException(status_code=503, detail=str(exc)) from exc
