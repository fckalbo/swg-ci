"""Admin API for pilot endpoints and enrollment codes."""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from .. import config
from ..admin_audit_chain import guarded_admin_change, record_admin_change
from ..auth import Identity
from ..licensing.store import resolve_license_context
from ..rbac import require_role
from ..util.timezone import utc_now
from . import rollout, store
from .agent_package import (
    LINUX_NOT_RELEASED,
    agent_darwin_info,
    agent_linux_info,
    agent_package_info,
    agent_packages_summary,
    build_agent_zip_bytes,
    build_darwin_agent_zip_bytes,
    build_linux_agent_zip_bytes,
    linux_agent_released,
)
from .software_signing import box_public_key_pem
from .hostname_match import normalize_hostname
from .license_view import enrich_endpoint

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/admin/endpoints", tags=["endpoints"])


class EnrollmentCodeBody(BaseModel):
    # P7: a GPO / Intune rollout reuses one code while PCs reboot over days (licence seats still cap).
    ttl_minutes: int = Field(default=30, ge=5, le=14 * 24 * 60)
    max_uses: int = Field(default=1, ge=1, le=1000)


class BulkDeleteBody(BaseModel):
    device_ids: list[str] = Field(default_factory=list)


_AUDIT_HOSTNAME_LOOKUPS = 200  # a bulk delete names at most this many hostnames in its trail row


async def _hostnames_for_audit(device_ids: list[str], tenant_id: str) -> list[str]:
    """Hostnames of the devices about to change, read before the change (a deleted row has none)."""
    names: list[str] = []
    for did in device_ids[:_AUDIT_HOSTNAME_LOOKUPS]:
        doc = await store.get_endpoint(device_id=did, tenant_id=tenant_id)
        names.append(str((doc or {}).get("hostname") or ""))
    return names


def _iso_field(value: Any) -> Any:
    if value is not None and hasattr(value, "isoformat"):
        return value.isoformat()
    return value


def _serialize_endpoint(
    doc: dict[str, Any],
    *,
    ctx,
    stale_cutoff,
    ad_name_by_host: dict[str, str],
    trust: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Enrich Mongo endpoint row with license + optional AD computer name.

    ``trust``: the appliance trust material, read once per list (C-06 serializes the whole fleet).
    """
    row = enrich_endpoint(doc, ctx, stale_cutoff=stale_cutoff)
    host_key = normalize_hostname(str(doc.get("hostname") or ""))
    row["ad_computer_name"] = ad_name_by_host.get(host_key)
    row["last_heartbeat"] = _iso_field(row.get("last_heartbeat"))
    row["enrolled_at"] = _iso_field(row.get("enrolled_at"))
    row["updated_at"] = _iso_field(row.get("updated_at"))
    telem = doc.get("telemetry") or {}
    ack = doc.get("desired_state_ack") or {}
    row["ca_fingerprint"] = telem.get("ca_fingerprint")
    row["ca_ok"] = telem.get("ca_ok")
    row["last_drift"] = ack.get("last_drift") or telem.get("last_drift")
    row["control_plane_url_rejected"] = bool(
        telem.get("control_plane_url_rejected") or ack.get("control_plane_url_rejected")
    )
    row["installed_browsers"] = doc.get("installed_browsers") or telem.get("installed_browsers") or []
    # AG-04: the interactive Windows user the agent reports (heartbeat telemetry, else the row).
    row["user"] = str(telem.get("os_user") or doc.get("os_user") or "").strip()[:128] or None
    # AG-07: written by the ack on every tick (desired_state.py); the console shows these PCs as
    # "needs agent update" / "refusing orders", never "on the path".
    # Round 2: "none" = this appliance has no client gateway address, so the PC has no proxy.
    row["desired_proxy_mode"] = doc.get("desired_proxy_mode")
    row["no_gateway"] = doc.get("desired_proxy_mode") == "none"
    row["appliance_pin"] = telem.get("appliance_pin")
    row["needs_agent_update"] = telem.get("needs_agent_update") is True
    refused = telem.get("refused")
    row["refused"] = (
        [str(code)[:128] for code in refused[:32] if isinstance(code, str)] if isinstance(refused, list) else []
    )
    try:
        from ..certificates import load_trust_material

        material = trust if trust is not None else load_trust_material()
        current = (material.get("ca_fingerprint") or "").upper()
        reported = str(telem.get("ca_fingerprint") or "").upper()
        if not reported and telem.get("ca_ok") is None:
            row["ca_trust"] = "unknown"
        elif current and reported and current == reported:
            row["ca_trust"] = "current"
        elif telem.get("ca_ok") is False or (reported and current and reported != current):
            row["ca_trust"] = "stale"
        elif telem.get("ca_ok") is True:
            row["ca_trust"] = "current"
        else:
            row["ca_trust"] = "unknown"
    except Exception:
        row["ca_trust"] = "unknown"
    # W2-PF11: the PC trusts the live CA neither as pinned nor as next (its last report): it can
    # no longer verify :8443 and needs re-enrolment because the appliance CA changed.
    try:
        from ..certificates import load_trust_material
        from .ca_transition import ca_sha256_of_pem, reenrol_needed

        material = trust if trust is not None else load_trust_material()
        row["ca_reenrol_needed"] = reenrol_needed(telem, ca_sha256_of_pem(material.get("ca_cert_pem") or ""))
    except Exception:
        row["ca_reenrol_needed"] = False
    return row


async def _ad_names_by_host() -> dict[str, str]:
    """Best-effort map of normalized hostname → AD computer name."""
    ad_name_by_host: dict[str, str] = {}
    try:
        from ..admin_directory_computers import _fetch_ldap_computers

        computers, _ = await _fetch_ldap_computers(search="")
        for c in computers:
            key = normalize_hostname(str(c.get("name") or c.get("dns_hostname") or ""))
            if key and key not in ad_name_by_host:
                ad_name_by_host[key] = str(c.get("name") or c.get("dns_hostname") or "")
    except Exception:
        logger.info("endpoints list: AD computer correlation skipped", exc_info=True)
    return ad_name_by_host


def _trust_material() -> dict[str, Any] | None:
    try:
        from ..certificates import load_trust_material

        return load_trust_material()
    except Exception:
        return None


# One list request reads at most this many rows of a registry view (Live / Archive) to count, search and
# page them (C-06). Far above any pack (Company 300-500+); past it the answer says ``complete: false``.
_FLEET_SCAN_MAX = 20000


@router.get("")
async def list_endpoints(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    status: str = Query("live"),
    q: str = Query("", max_length=200),
    health: str = Query(""),
    order: str = Query("heartbeat"),
    principal: Identity = Depends(require_role("endpoint_reader")),
    os_family: Annotated[str, Query(alias="os", max_length=16)] = "",
) -> dict[str, Any]:
    """List enrolled pilot endpoints (W4-H: helpdesk may read agent status).

    C-06 / AG-06: the console pages on the server. ``q`` (hostname, device id, AD name, user, UPN, IP)
    and ``health`` (onPath | silent | offPath | controlUnreachable | oldCert | agentRefusing) filter every row of the
    view, ``os`` (windows | linux | macos | unknown, W7-LINUX) keeps one OS family, ``order=problems``
    sorts problems first (default: last heartbeat first). ``total`` counts the
    rows that match, ``status_total`` the whole view, ``health`` the tiles over the whole view.
    """
    from . import fleet_health

    kind = (status or "live").strip().lower()
    if kind not in store.LIST_STATUSES:
        raise HTTPException(status_code=400, detail="status must be live, archive, or all")
    health_key = (health or "").strip()
    if health_key and health_key not in fleet_health.HEALTH_FILTERS:
        raise HTTPException(
            status_code=400,
            detail="health must be one of: " + ", ".join(sorted(fleet_health.HEALTH_FILTERS)),
        )
    order_key = (order or "heartbeat").strip().lower()
    if order_key not in ("heartbeat", "problems"):
        raise HTTPException(status_code=400, detail="order must be heartbeat or problems")
    os_key = (os_family or "").strip()
    if os_key and os_key not in fleet_health.OS_FILTERS:
        raise HTTPException(
            status_code=400,
            detail="os must be one of: " + ", ".join(sorted(fleet_health.OS_FILTERS)),
        )
    return await query_endpoints(
        tenant_id=principal.tenant_id or "global",
        status=kind,
        q=q,
        health=health_key,
        os_family=os_key,
        order=order_key,
        skip=skip,
        limit=min(limit, 500),
    )


async def query_endpoints(
    *,
    tenant_id: str,
    status: str,
    q: str = "",
    health: str = "",
    os_family: str = "",
    order: str = "heartbeat",
    skip: int = 0,
    limit: int = 100,
) -> dict[str, Any]:
    """The Computers list over the whole view: search, health filter, order, then one page.

    Shared by ``GET /admin/endpoints`` and the global search PCs group (``search_api``), so both
    find every PC with the same matcher. Arguments are already validated.
    """
    from . import fleet_health

    kind = status
    health_key = health
    order_key = order
    page_limit = limit

    ctx = await resolve_license_context()
    max_endpoints = int(ctx.payload.max_endpoints) if ctx.payload else 50
    active = await store.count_active_endpoints(tenant_id=tenant_id)
    raw_items = await store.list_endpoints(
        tenant_id=tenant_id,
        skip=0,
        limit=_FLEET_SCAN_MAX,
        status=kind,
    )
    stale_cutoff = utc_now() - timedelta(days=config.PILOT_STALE_HEARTBEAT_DAYS)
    ad_name_by_host = await _ad_names_by_host()
    trust = _trust_material()
    rows = [
        _serialize_endpoint(
            doc,
            ctx=ctx,
            stale_cutoff=stale_cutoff,
            ad_name_by_host=ad_name_by_host,
            trust=trust,
        )
        for doc in raw_items
    ]
    now = utc_now().timestamp()
    host_counts: dict[str, int] = {}
    for row in rows:
        row["path_status"] = fleet_health.path_status(row, now)
        key = normalize_hostname(str(row.get("hostname") or ""))
        if key:
            host_counts[key] = host_counts.get(key, 0) + 1
    for row in rows:
        key = normalize_hostname(str(row.get("hostname") or ""))
        row["duplicate_hostname"] = bool(key) and host_counts.get(key, 0) > 1

    matched = [
        r
        for r in rows
        if fleet_health.matches_search(r, q)
        and (not health_key or fleet_health.matches_health(r, health_key, now))
        and fleet_health.matches_os(r, os_family)
    ]
    if order_key == "problems":
        matched.sort(key=lambda r: fleet_health.problems_first_key(r, now))
    items = matched[skip : skip + page_limit]
    licensed_seats = sum(1 for i in rows if i.get("license_valid"))
    return {
        "items": items,
        "status": kind,
        "skip": skip,
        "limit": page_limit,
        "total": len(matched),
        "status_total": len(rows),
        "complete": len(raw_items) < _FLEET_SCAN_MAX,
        "health": fleet_health.health_counts(rows, now),
        "os_counts": fleet_health.os_counts(rows),  # whole view, like health (round 6)
        "utilization": {"active": active, "max": max_endpoints, "licensed": licensed_seats},
        "license": _license_summary(ctx),
    }


def _license_summary(ctx) -> dict[str, Any]:
    from ..licensing.floor import licence_story

    out: dict[str, Any] = {"status": ctx.status.value, "valid": ctx.is_valid, "message": ctx.message or ""}
    story = licence_story(ctx)
    if story:  # OPS-05 r3: the paid licence's state, and that the box runs on the Community pack
        out.update(status=story["status"], message=story["story"], running_on=story["running_on"])
    return out


@router.get("/windows-agent")
async def windows_agent_info(
    principal: Identity = Depends(require_role("auditor")),
) -> dict[str, Any]:
    """Report whether the Windows agent install bundle is available for download."""
    _ = principal
    info = agent_package_info()
    info["configured_dir"] = config.SWG_AGENT_WINDOWS_DIR or None
    return info


@router.get("/agent-packages")
async def agent_packages_info(
    principal: Identity = Depends(require_role("auditor")),
) -> dict[str, Any]:
    """Availability of Windows / Linux / macOS agent bundles (Wave 4)."""
    _ = principal
    return agent_packages_summary()


@router.get("/windows-agent/download")
async def windows_agent_download(
    principal: Identity = Depends(require_role("admin")),
):
    """Download ``SWG-Agent-Windows.zip`` (manual install on corporate Windows PCs)."""
    _ = principal
    try:
        payload, filename = build_agent_zip_bytes(await box_public_key_pem())
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    return StreamingResponse(
        iter([payload]),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/linux-agent")
async def linux_agent_info(
    principal: Identity = Depends(require_role("auditor")),
) -> dict[str, Any]:
    _ = principal
    return agent_linux_info()


@router.get("/linux-agent/download")
async def linux_agent_download(
    principal: Identity = Depends(require_role("admin")),
):
    _ = principal
    try:
        if not linux_agent_released():  # before the box key: say why, not that Mongo is down
            raise FileNotFoundError(LINUX_NOT_RELEASED)
        payload, filename = build_linux_agent_zip_bytes(await box_public_key_pem())
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return StreamingResponse(
        iter([payload]),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/darwin-agent")
async def darwin_agent_info(
    principal: Identity = Depends(require_role("auditor")),
) -> dict[str, Any]:
    _ = principal
    return agent_darwin_info()


@router.get("/darwin-agent/download")
async def darwin_agent_download(
    principal: Identity = Depends(require_role("admin")),
):
    _ = principal
    try:
        payload, filename = build_darwin_agent_zip_bytes()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return StreamingResponse(
        iter([payload]),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/enrollment-codes")
async def list_enrollment_codes(
    principal: Identity = Depends(require_role("admin")),
) -> dict[str, Any]:
    """List enrolment codes (metadata only — never plaintext or hash)."""
    tenant_id = principal.tenant_id or "global"
    try:
        items = await store.list_enrollment_codes(tenant_id=tenant_id)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return {"items": items}


@router.get("/rollout")
async def endpoints_rollout(
    principal: Identity = Depends(require_role("admin")),
    page: int = Query(1, ge=1, le=10_000),
    page_size: int = Query(50, ge=1, le=rollout.ROLLOUT_MAX_PAGE_SIZE),
) -> dict[str, Any]:
    """Per-PC roll-out view: enrolled / refused / never_seen."""
    tenant_id = principal.tenant_id or "global"
    return await rollout.build_rollout_page(tenant_id=tenant_id, page=page, page_size=page_size)


@router.post("/enrollment-codes")
async def create_enrollment_code(
    body: EnrollmentCodeBody,
    request: Request = None,
    principal: Identity = Depends(require_role("helpdesk_or_admin")),
) -> dict[str, Any]:
    """Create a re-enrol / repair code (W4-H: helpdesk may)."""
    tenant_id = principal.tenant_id or "global"
    started = {"ttl_minutes": body.ttl_minutes, "max_uses": body.max_uses}

    async def perform() -> tuple[str, dict[str, Any]]:
        try:
            return await store.create_enrollment_code(
                tenant_id=tenant_id,
                ttl_minutes=body.ttl_minutes,
                max_uses=body.max_uses,
                created_by=principal.user_id or "admin",
            )
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    raw_code, meta = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant_id,
        action="enrollment_code_create",
        started_details=started,
        perform=perform,
        completed_details=lambda pair: {
            "code_id": pair[1]["code_id"],
            "max_uses": pair[1]["max_uses"],
            "expires_at": pair[1]["expires_at"].isoformat(),
        },
    )
    return {
        "code": raw_code,
        "code_id": meta["code_id"],
        "expires_at": meta["expires_at"].isoformat(),
        "max_uses": meta["max_uses"],
        "tenant_id": tenant_id,
    }


@router.delete("/enrollment-codes/{code_id}")
async def revoke_enrollment_code(
    code_id: str,
    request: Request = None,
    principal: Identity = Depends(require_role("admin")),
) -> dict[str, str]:
    started = {"code_id": code_id}
    tenant_id = principal.tenant_id or "global"

    async def perform() -> bool:
        ok = await store.revoke_enrollment_code(code_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Enrollment code not found")
        return ok

    await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant_id,
        action="enrollment_code_revoke",
        started_details=started,
        perform=perform,
        completed_details=lambda _o: started,
    )
    return {"status": "revoked", "code_id": code_id}


@router.post("/delete")
async def bulk_delete_endpoints(
    body: BulkDeleteBody,
    request: Request = None,
    principal: Identity = Depends(require_role("admin")),
) -> dict[str, Any]:
    tenant_id = principal.tenant_id or "global"
    hostnames = await _hostnames_for_audit(body.device_ids, tenant_id)
    started = {"device_ids": list(body.device_ids), "hostnames": hostnames}

    async def perform() -> int:
        try:
            return await store.delete_devices(device_ids=body.device_ids, tenant_id=tenant_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=409, detail="Cannot delete a live device; revoke first") from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail="Device not found") from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    deleted = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant_id,
        action="endpoint_delete",
        started_details=started,
        perform=perform,
        completed_details=lambda n: {**started, "deleted": n},
    )
    logger.info("pilot endpoints bulk-deleted count=%s actor=%s", deleted, principal.user_id or "admin")
    return {"status": "deleted", "deleted": deleted}


@router.delete("/{device_id}")
async def delete_endpoint(
    device_id: str,
    request: Request = None,
    principal: Identity = Depends(require_role("admin")),
) -> dict[str, str]:
    tenant_id = principal.tenant_id or "global"
    hostnames = await _hostnames_for_audit([device_id], tenant_id)
    started = {"device_ids": [device_id], "hostnames": hostnames}

    async def perform() -> bool:
        try:
            ok = await store.delete_device(device_id=device_id, tenant_id=tenant_id)
        except PermissionError as exc:
            raise HTTPException(status_code=409, detail="Cannot delete a live device; revoke first") from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail="Device not found") from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        if not ok:
            raise HTTPException(status_code=404, detail="Device not found")
        return ok

    await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant_id,
        action="endpoint_delete",
        started_details=started,
        perform=perform,
        completed_details=lambda _o: {**started, "deleted": 1},
    )
    logger.info("pilot endpoint deleted device_id=%s actor=%s", device_id, principal.user_id or "admin")
    return {"status": "deleted", "device_id": device_id}


@router.post("/{device_id}/revoke")
async def revoke_endpoint(
    device_id: str,
    request: Request = None,
    principal: Identity = Depends(require_role("helpdesk_or_admin")),
) -> dict[str, str]:
    """Revoke a device so it can be re-enrolled (W4-H: helpdesk may)."""
    tenant_id = principal.tenant_id or "global"
    hostnames = await _hostnames_for_audit([device_id], tenant_id)
    started = {"device_id": device_id, "hostname": hostnames[0] if hostnames else None}

    async def perform() -> bool:
        ok = await store.revoke_device(device_id=device_id, tenant_id=tenant_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Device not found")
        return ok

    await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant_id,
        action="endpoint_revoke",
        started_details=started,
        perform=perform,
        completed_details=lambda _o: started,
    )
    return {"status": "revoked", "device_id": device_id}
