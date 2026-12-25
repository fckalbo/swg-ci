"""
Directory computers: read AD/LDAP computer objects and correlate with enrolled pilot agents.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, status

from . import config
from .admin_directory_users import _last_sync_iso_from_component
from .admin_keycloak_ldap import (
    LdapComputerSearch,
    _cfg_first,
    _kc_configured,
    _list_user_storage_components,
    _ldap_list_computers_sync,
    _master_token,
    _pick_ldap_component,
    _resolve_ldap_bind_password,
    require_sso_on,
)
from .async_runtime import run_blocking
from .auth import Identity, require_role
from .ldap_connect import LDAP_TLS_UNVERIFIED_DETAIL, LdapTlsUnverified
from .licensing.store import resolve_license_context
from .pilot import store
from .pilot.hostname_match import index_endpoints_by_hostname, normalize_hostname
from .pilot.license_view import enrich_endpoint, endpoint_consumes_seat
from .util.timezone import utc_now

logger = logging.getLogger(__name__)

router = APIRouter()


def _merge_computer_row(
    computer: dict[str, Any],
    *,
    ep_by_host: dict[str, dict[str, Any]],
    ctx,
    stale_cutoff,
) -> dict[str, Any]:
    """Attach agent enrollment and license state to an LDAP computer row."""
    keys = {
        normalize_hostname(str(computer.get("name") or "")),
        normalize_hostname(str(computer.get("dns_hostname") or "")),
    }
    keys.discard("")
    ep = next((ep_by_host[k] for k in keys if k in ep_by_host), None)
    row = {
        "name": computer.get("name") or "",
        "dns_hostname": computer.get("dns_hostname") or "",
        "operating_system": computer.get("operating_system") or "",
        "source": "LDAP",
        "agent_enrolled": ep is not None,
        "device_id": ep.get("device_id") if ep else None,
        "endpoint_status": ep.get("status") if ep else None,
        "last_heartbeat": ep.get("last_heartbeat") if ep else None,
        "seat_license_valid": ep.get("seat_license_valid") if ep else None,
        "seat_counts_toward_limit": endpoint_consumes_seat(ep, stale_cutoff=stale_cutoff) if ep else False,
        "license_valid": False,
        "license_status": ctx.status.value,
        "appliance_license_valid": ctx.is_valid,
    }
    if ep:
        enriched = enrich_endpoint(ep, ctx, stale_cutoff=stale_cutoff)
        row["license_valid"] = enriched["license_valid"]
        row["seat_license_valid"] = enriched.get("seat_license_valid")
        row["seat_counts_toward_limit"] = enriched.get("seat_counts_toward_limit")
    return row


def _directory_body(
    query: LdapComputerSearch,
    items: list[dict[str, Any]],
    last_sync: str | None,
    **extra: Any,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        **extra,
        "items": items,
        "computers_dn": query.computers_dn,
        "computers_dn_source": query.computers_dn_source,
        "last_sync": last_sync,
    }
    if query.warning:
        body["warning"] = query.warning
    return body


async def _snapshot_computers(*, tenant: str, search: str = "") -> tuple[LdapComputerSearch, str | None] | None:
    """Return imported inventory computers when a snapshot exists.

    W11 round 6: the sync policy is read only when the snapshot does not carry its own OUs; an unreadable
    one is a 503 ``directory_policy_unreadable``, never the default policy's empty OU list."""
    from .directory_sync.service import policy_unreadable_error
    from .directory_sync.store import PolicyUnreadable, load_policy, load_snapshot

    snapshot = await load_snapshot(tenant)
    if snapshot is None or not snapshot.computers:
        return None
    q = (search or "").strip().lower()
    rows: list[dict[str, Any]] = []
    for rec in snapshot.computers:
        if q and q not in rec.name.lower() and q not in rec.dns_hostname.lower():
            continue
        rows.append(
            {
                "name": rec.name,
                "dns_hostname": rec.dns_hostname,
                "operating_system": rec.operating_system,
            }
        )
    bases = snapshot.selected_ou_dns
    if not bases:
        try:
            bases = (await load_policy(tenant)).selected_ou_dns
        except PolicyUnreadable as exc:
            raise policy_unreadable_error(exc) from exc
    return (
        LdapComputerSearch(
            rows=rows,
            computers_dn=",".join(bases),
            computers_dn_source="sync_policy",
            warning=None if rows else "no computer objects in imported snapshot",
        ),
        snapshot.synced_at,
    )


async def _fetch_ldap_computers(*, search: str = "") -> tuple[LdapComputerSearch, str | None]:
    """Load computer objects from LDAP using Keycloak federation bind settings. 409 when SSO is off."""
    require_sso_on()
    if not _kc_configured():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Keycloak admin not configured",
        )
    async with httpx.AsyncClient() as client:
        token = await _master_token(client)
        comps = await _list_user_storage_components(client, token)
        ldap = _pick_ldap_component(comps)
        if not ldap:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="No LDAP user storage provider found for this realm.",
            )
        cfg = ldap.get("config") or {}
        if not isinstance(cfg, dict):
            cfg = {}
        bind_pw = _cfg_first(cfg, "bindCredential")
        if not bind_pw or set(bind_pw) <= {"*"} or bind_pw.startswith("***"):
            bind_pw = await _resolve_ldap_bind_password(cfg)
        if not bind_pw:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="LDAP bind password unavailable — re-save LDAP settings with bind password.",
            )
        users_dn = _cfg_first(cfg, "usersDn")
        try:
            query = await run_blocking(
                _ldap_list_computers_sync,
                connection_url=_cfg_first(cfg, "connectionUrl"),
                bind_dn=_cfg_first(cfg, "bindDn"),
                bind_password=bind_pw,
                users_dn=users_dn,
                use_start_tls=_cfg_first(cfg, "startTls").lower() in ("true", "1", "yes"),
                search=search,
            )
        except LdapTlsUnverified as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=LDAP_TLS_UNVERIFIED_DETAIL) from exc
        last_sync = _last_sync_iso_from_component(ldap)
    return query, last_sync


@router.get("/admin/directory/computers")
async def directory_computers_list(
    principal: Identity = Depends(require_role("directory_reader")),
    search: str = Query("", max_length=256),
):
    """List AD/LDAP computer objects with pilot agent + seat license correlation."""
    void = principal
    _ = void
    q = (search or "").strip()
    if q and len(q) < 2:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="search must be empty or at least 2 characters",
        )
    tenant_id = (principal.tenant_id or "global").strip() or "global"
    snap = await _snapshot_computers(tenant=tenant_id, search=q)
    if snap is not None:
        query, last_sync = snap
    else:
        query, last_sync = await _fetch_ldap_computers(search=q)
    ctx = await resolve_license_context()
    stale_cutoff = utc_now() - timedelta(days=config.PILOT_STALE_HEARTBEAT_DAYS)
    endpoints = await store.list_endpoints(tenant_id=tenant_id, skip=0, limit=500)
    ep_by_host = index_endpoints_by_hostname(endpoints)
    items = [
        _merge_computer_row(c, ep_by_host=ep_by_host, ctx=ctx, stale_cutoff=stale_cutoff)
        for c in query.rows
    ]
    enrolled = sum(1 for i in items if i.get("agent_enrolled"))
    licensed = sum(1 for i in items if i.get("license_valid"))
    return _directory_body(
        query,
        items,
        last_sync,
        summary={
            "total": len(items),
            "agent_enrolled": enrolled,
            "licensed_seats": licensed,
        },
    )


@router.post("/admin/directory/computers/sync")
async def directory_computers_sync(
    principal: Identity = Depends(require_role("admin")),
):
    """Refresh LDAP computer inventory (live query; no Keycloak user sync)."""
    query, last_sync = await _fetch_ldap_computers(search="")
    tenant_id = (principal.tenant_id or "global").strip() or "global"
    ctx = await resolve_license_context()
    stale_cutoff = utc_now() - timedelta(days=config.PILOT_STALE_HEARTBEAT_DAYS)
    endpoints = await store.list_endpoints(tenant_id=tenant_id, skip=0, limit=500)
    ep_by_host = index_endpoints_by_hostname(endpoints)
    items = [
        _merge_computer_row(c, ep_by_host=ep_by_host, ctx=ctx, stale_cutoff=stale_cutoff)
        for c in query.rows
    ]
    return _directory_body(
        query,
        items,
        last_sync,
        status="ok",
        detail=f"Refreshed {len(items)} computer(s) from directory",
    )
