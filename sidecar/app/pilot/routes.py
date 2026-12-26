"""Pilot connector HTTP routes (enroll + heartbeat)."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from .. import config, database
from ..admin_audit_chain import guarded_admin_change, record_admin_change
from ..auth import get_tenant_id
from ..jwt_support import decode_local_service_jwt
from ..jwt_tokens import issue_pilot_device_token
from ..http_client_ip import client_ip_for_rate_limit
from ..licensing.guard import enforce_pilot_license
from . import store

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/pilot", tags=["pilot"])


class EnrollBody(BaseModel):
    code: str = Field(..., min_length=8, max_length=128)
    hostname: str = Field(..., min_length=1, max_length=255)
    os: str = Field(..., min_length=1, max_length=64)


class HeartbeatBody(BaseModel):
    device_id: str | None = None
    os: str | None = None
    proxy_ok: bool | None = None
    offline_spool_depth: int | None = None
    protection_hint: str | None = None
    ca_fingerprint: str | None = None
    ca_ok: bool | None = None
    installed_browsers: list[dict[str, str]] | None = None
    hostname: str | None = Field(default=None, max_length=255)
    os_user: str | None = Field(default=None, max_length=128)
    control_plane_url_rejected: bool | None = None


def _load_public_key() -> str:
    from pathlib import Path

    key_path = Path(config.JWT_PUBLIC_KEY_PATH)
    if not key_path.is_absolute():
        key_path = Path(__file__).resolve().parents[2] / key_path
    return key_path.read_text(encoding="utf-8")


async def _enrollment_code_creator(code_id: str | None) -> str:
    """The admin who made the enrolment code: the accountable actor of a device enrolment."""
    coll = database.authenticated_collection(store.CODES_COLLECTION) if code_id else None
    doc = await coll.find_one({"code_id": code_id}) if coll is not None else None
    return str((doc or {}).get("created_by") or "") or "unknown"


async def get_pilot_device(request: Request) -> dict[str, Any]:
    """Authenticate pilot device via Bearer JWT (aud=swg-pilot-device)."""
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing device token")
    token = auth.split(" ", 1)[1].strip()
    try:
        claims = decode_local_service_jwt(
            token,
            public_key_pem=_load_public_key(),
            audience=config.JWT_AUDIENCE_PILOT,
            issuer=config.JWT_ISSUER or None,
        )
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid device token") from exc
    device_id = str(claims.get("device_id") or claims.get("sub") or "")
    tenant_id = str(claims.get("tenant_id") or "global")
    if not device_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid device token claims")
    doc = await store.get_endpoint(device_id=device_id, tenant_id=tenant_id)
    if not doc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid device token")
    if str(doc.get("status") or "") != "active":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid device token")
    if not store.token_gen_accepted(claims, doc):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid device token")
    return {"device_id": device_id, "tenant_id": tenant_id}


async def _record_refusal_list_row(
    *, tenant_id: str, reason: str, hostname: str, source_ip: str, code_id: str | None
) -> None:
    try:
        await store.record_enroll_refusal(
            tenant_id=tenant_id,
            reason=reason,
            hostname=hostname,
            source_ip=source_ip,
            code_id=code_id,
        )
    except Exception:
        logger.warning("pilot enroll refusal record failed", exc_info=True)


async def _record_refusal_trail_row(
    request: Request | None, *, tenant_id: str, reason: str, hostname: str, source_ip: str, code_id: str | None
) -> None:
    """W6-R (founder ruling 2026-12-20, L3141): one admin-trail row, rate-limited (store.refusal_trail_slot).
    Never the code or a token; never a started/failed pair. The caller is not authenticated: actor unknown."""
    try:
        slot = await store.refusal_trail_slot(source_ip=source_ip, reason=reason)
        if slot is None:
            return
        if slot["kind"] == "suppressed":
            action = "endpoint_enroll_refused_suppressed"
            details: dict[str, Any] = {
                "cap_per_hour": slot["cap_per_hour"],
                "hour_start": slot["hour_start"],
                "limiter": slot["limiter"],
            }
        else:
            action = "endpoint_enroll_refused"
            details = {"reason": reason, "hostname": store.sanitize_refusal_hostname(hostname)}
            if code_id:
                details["code_id"] = str(code_id)[:64]
        await record_admin_change(request, user_id="unknown", tenant_id=tenant_id, action=action, details=details)
    except Exception:
        logger.warning("pilot enroll refusal trail row not written", exc_info=True)


async def _record_refusal_safe(
    request: Request | None,
    *,
    tenant_id: str,
    reason: str | None,
    hostname: str,
    source_ip: str,
    raw_code: str | None = None,
) -> None:
    """Best-effort refusal records: the refused-enrolment list and one rate-limited admin-trail row.
    A write failure must never change the enrol answer. The two writes run side by side so a slow
    store does not add its wait twice to the answer."""
    code_id: str | None = None
    if reason is None:
        try:
            reason, code_id = await store.classify_enrollment_refusal(raw_code=raw_code, tenant_id=tenant_id)
        except Exception:
            logger.warning("pilot enroll refusal classify failed", exc_info=True)
            reason = "store_down"
    kwargs = {
        "tenant_id": tenant_id,
        "reason": reason,
        "hostname": hostname,
        "source_ip": source_ip,
        "code_id": code_id,
    }
    await asyncio.gather(_record_refusal_list_row(**kwargs), _record_refusal_trail_row(request, **kwargs))


@router.post("/enroll")
async def pilot_enroll(request: Request, body: EnrollBody) -> dict[str, Any]:
    """Register a pilot connector using a one-time admin enrollment code."""
    tenant_id = get_tenant_id() or "global"
    client_ip = client_ip_for_rate_limit(request)
    hostname = body.hostname.strip()
    try:
        await enforce_pilot_license()
    except HTTPException as exc:
        await _record_refusal_safe(
            request,
            tenant_id=tenant_id,
            reason="licence",
            hostname=hostname,
            source_ip=client_ip,
        )
        raise
    try:
        await store.enforce_enroll_rate_limit(client_ip)
    except PermissionError as exc:
        await _record_refusal_safe(
            request,
            tenant_id=tenant_id,
            reason="rate_limited",
            hostname=hostname,
            source_ip=client_ip,
        )
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    # Authorise the code before the guarded change: a wrong guess writes no started/failed pair, only the
    # rate-limited refused row (W6-R).
    try:
        await store.assert_enrollment_code_usable(body.code.strip(), tenant_id)
    except ValueError as exc:
        store.record_enroll_auth_failure(reason=str(exc), hostname=hostname)
        await _record_refusal_safe(
            request,
            tenant_id=tenant_id,
            reason=None,
            hostname=hostname,
            source_ip=client_ip,
            raw_code=body.code.strip(),
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        await _record_refusal_safe(
            request,
            tenant_id=tenant_id,
            reason="store_down",
            hostname=hostname,
            source_ip=client_ip,
        )
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    started = {"hostname": hostname, "os": body.os.strip()}

    async def perform() -> dict[str, Any]:
        try:
            return await store.enroll_device(
                raw_code=body.code.strip(),
                hostname=hostname,
                os_name=body.os.strip(),
                tenant_id=tenant_id,
            )
        except PermissionError as exc:
            await _record_refusal_safe(
                request,
                tenant_id=tenant_id,
                reason="no_seats",
                hostname=hostname,
                source_ip=client_ip,
            )
            raise HTTPException(
                status_code=status.HTTP_402_PAYMENT_REQUIRED,
                detail={"code": "SEAT_LIMIT", "message": str(exc)},
            ) from exc
        except ValueError as exc:
            # Code was usable at the pre-check; a race (last use taken) is still a 400, with trail.
            await _record_refusal_safe(
                request,
                tenant_id=tenant_id,
                reason=None,
                hostname=hostname,
                source_ip=client_ip,
                raw_code=body.code.strip(),
            )
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except RuntimeError as exc:
            await _record_refusal_safe(
                request,
                tenant_id=tenant_id,
                reason="store_down",
                hostname=hostname,
                source_ip=client_ip,
            )
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    async def creator_for(doc: dict[str, Any]) -> str:
        return await _enrollment_code_creator(doc.get("enrollment_code_id"))

    doc = await guarded_admin_change(
        request,
        user_id="unknown",
        tenant_id=tenant_id,
        action="endpoint_enroll",
        started_details=started,
        perform=perform,
        completed_details=lambda d: {
            "device_id": d["device_id"],
            "hostname": d.get("hostname"),
            "os": d.get("os"),
            "enrollment_code_id": d.get("enrollment_code_id"),
        },
        completed_user_id=creator_for,
    )

    device_token = issue_pilot_device_token(
        device_id=doc["device_id"],
        tenant_id=tenant_id,
        gen=int(doc.get("token_gen") or 0),
    )
    from .software_signing import appliance_pin

    return {
        "device_id": doc["device_id"],
        "device_token": device_token,
        "tenant_id": tenant_id,
        "status": "active",
        # F-002: the agent compares these with its install bundle and aborts on a mismatch.
        "appliance_pin": await appliance_pin(),
    }


async def _heartbeat_activity(tenant_id: str, raw: Any) -> dict[str, Any] | None:
    """Endpoint activity fields of a heartbeat (``None`` value = unset). ``session_users`` are kept
    only while the box switch is on; service accounts and session 0 are dropped here too."""
    if not isinstance(raw, dict):
        return None
    from ..endpoint_activity import policy as activity_policy

    storable = "session_users" in raw and await activity_policy.session_users_storable(tenant_id)
    return activity_policy.heartbeat_fields(raw, storable=storable)


@router.post("/heartbeat")
async def pilot_heartbeat(
    request: Request,
    device: dict[str, Any] = Depends(get_pilot_device),
) -> dict[str, Any]:
    """Update last_seen for an enrolled device (async-friendly, O(1) Mongo update)."""
    try:
        await enforce_pilot_license(heartbeat=True)
    except HTTPException as exc:
        await store.mark_seat_license_invalid(
            device_id=device["device_id"],
            tenant_id=device["tenant_id"],
        )
        raise
    body: HeartbeatBody | None = None
    raw: Any = None
    try:
        raw = await request.json()
        if isinstance(raw, dict):
            body = HeartbeatBody.model_validate(raw)
    except Exception:
        body = None
    # W7 AS-1: activity_state / session_users / activity_sensor (contract heartbeat section), read
    # apart from HeartbeatBody so a malformed one never costs the rest of the heartbeat.
    activity = await _heartbeat_activity(device["tenant_id"], raw)
    telem: dict[str, Any] | None = None
    if body is not None:
        telem = {}
        if body.os is not None:
            telem["os"] = body.os[:64]
        if body.proxy_ok is not None:
            telem["proxy_ok"] = body.proxy_ok
        if body.offline_spool_depth is not None:
            telem["offline_spool_depth"] = int(body.offline_spool_depth)
        if body.protection_hint is not None:
            telem["protection_hint"] = body.protection_hint[:64]
        if body.ca_fingerprint is not None:
            telem["ca_fingerprint"] = body.ca_fingerprint[:128]
        if body.ca_ok is not None:
            telem["ca_ok"] = body.ca_ok
        if body.installed_browsers is not None:
            from ..browser_catalog.inventory import normalize_installed

            telem["installed_browsers"] = normalize_installed(body.installed_browsers)
        if body.os_user:
            telem["os_user"] = body.os_user.strip()[:128]
        if body.hostname:
            telem["hostname"] = body.hostname.strip()[:255]
        if body.control_plane_url_rejected is not None:
            telem["control_plane_url_rejected"] = bool(body.control_plane_url_rejected)
        if not telem:
            telem = None
    last_ip = client_ip_for_rate_limit(request)
    if not last_ip or last_ip.lower() == "unknown":
        last_ip = None
    ok = await store.record_heartbeat(
        device_id=device["device_id"],
        tenant_id=device["tenant_id"],
        seat_license_valid=True,
        telemetry=telem,
        last_ip=last_ip,
        hostname=(body.hostname.strip()[:255] if body is not None and body.hostname else None),
        os_user=(body.os_user.strip()[:128] if body is not None and body.os_user else None),
        activity=activity,
    )
    if not ok:
        raise HTTPException(status_code=404, detail="Device not found or revoked")
    try:
        from ..browser_catalog.reachability import is_alert_os, sync_unreachable_notification

        os_name = (
            (body.os if body is not None else None)
            or device.get("os")
            or (device.get("telemetry") or {}).get("os")
        )
        if is_alert_os(os_name):  # W7-LINUX row 7: Windows and Linux
            await sync_unreachable_notification(device["tenant_id"])
    except Exception:
        logger.debug("endpoint.unreachable refresh after heartbeat skipped", exc_info=True)
    # PR11 Case Assembly: throttled pilot.heartbeat → amastan:events (never DLP stream)
    try:
        from .. import config as app_config
        from .. import database as db
        from ..correlation import events as corr_events
        from ..redis_call import redis_call_or_none

        if app_config.FF_CORRELATOR_ENABLED and db.redis_client is not None:
            throttle_key = f"pilot:case_emit:{device['device_id']}"
            ttl = max(60, int(app_config.CORRELATOR_PILOT_EMIT_SECONDS))
            acquired = await redis_call_or_none(db.redis_client.set, throttle_key, "1", nx=True, ex=ttl)
            if acquired:
                hn = (
                    (body.hostname.strip()[:255] if body is not None and body.hostname else None)
                    or device.get("hostname")
                )
                person = (
                    (body.os_user.strip()[:128] if body is not None and body.os_user else None)
                    or device.get("os_user")
                )
                await corr_events.emit_event(
                    kind="pilot.heartbeat",
                    tenant_id=str(device.get("tenant_id") or "global"),
                    device_id=str(device["device_id"]),
                    person=person,
                    hostname=hn,
                    site=app_config.CASE_ASSEMBLY_SITE_ID,
                    summary=f"pilot heartbeat {device['device_id']}",
                    source_type="live",
                )
    except Exception:
        logger.debug("pilot case-assembly emit skipped", exc_info=True)
    return {"status": "ok", "device_id": device["device_id"]}


@router.post("/refresh")
async def pilot_refresh(
    device: dict[str, Any] = Depends(get_pilot_device),
) -> dict[str, Any]:
    """Mint a new 30d device JWT. Previous generation stays valid for 10 minutes."""
    try:
        await enforce_pilot_license(heartbeat=True)
    except HTTPException as exc:
        await store.mark_seat_license_invalid(
            device_id=device["device_id"],
            tenant_id=device["tenant_id"],
        )
        raise
    doc = await store.get_endpoint(device_id=device["device_id"], tenant_id=device["tenant_id"])
    if not doc or str(doc.get("status") or "") != "active":
        raise HTTPException(status_code=404, detail="Device not found or revoked")
    new_gen = await store.rotate_token_gen(device_id=device["device_id"], tenant_id=device["tenant_id"])
    device_token = issue_pilot_device_token(
        device_id=device["device_id"],
        tenant_id=device["tenant_id"],
        gen=new_gen,
    )
    return {
        "device_id": device["device_id"],
        "device_token": device_token,
        "tenant_id": device["tenant_id"],
    }


@router.get("/status")
async def pilot_status(device: dict[str, Any] = Depends(get_pilot_device)) -> dict[str, Any]:
    """Endpoint agent status: license, features, and seat validity for tray/UI."""
    from .. import config
    from ..licensing.schema import Feature
    from ..licensing.store import resolve_license_context

    ctx = await resolve_license_context()
    doc = await store.get_endpoint(device_id=device["device_id"], tenant_id=device["tenant_id"])
    features = list(ctx.payload.enabled_features) if ctx.payload else []
    seat_ok = True
    device_status = "unknown"
    if doc:
        device_status = str(doc.get("status") or "unknown")
        seat_ok = bool(doc.get("seat_license_valid", True))
    license_valid = ctx.is_valid and seat_ok
    web_on = ctx.is_valid and (
        config.SWG_LICENSE_ENFORCE_DATA_PLANE or ctx.has_feature(Feature.CATEGORY_BLOCKING)
    )
    return {
        "device_id": device["device_id"],
        "device_status": device_status,
        "license_status": ctx.status.value,
        "license_valid": license_valid,
        "seat_license_valid": seat_ok,
        "license_message": ctx.message or "",
        "enabled_features": features,
        "web_filtering": web_on,
        "email_filtering": ctx.has_feature(Feature.EMAIL_FILTERING),
        "dlp_scanning": ctx.has_feature(Feature.DLP_SCANNING),
        "dlp_endpoint_visibility": ctx.has_feature(Feature.DLP_ENDPOINT_VISIBILITY)
        or ctx.has_feature(Feature.DLP_SCANNING),
        "dlp_endpoint_enforce": ctx.has_feature(Feature.DLP_ENDPOINT_ENFORCE),
        "data_plane_enforced": config.SWG_LICENSE_ENFORCE_DATA_PLANE,
    }
