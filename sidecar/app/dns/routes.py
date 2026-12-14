"""DNS block APIs — Blocky-backed (M1 PR2). Distinct from /admin/network/dns resolvers."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from .. import config
from ..auth import Identity, require_role
from . import blocky_client, store
from ..modules import require_module
from .metrics import bump_dns_block

logger = logging.getLogger(__name__)

router = APIRouter(tags=["dns"], dependencies=[require_module("dns")])


class DnsBlockRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=253)
    list: str = Field(default="amastan", max_length=64)


@router.get("/dns/blocks")
async def dns_blocks_list(principal: Identity = Depends(require_role("auditor"))):
    """List custom blocked domains (auditor+)."""
    _ = principal
    domains = await store.list_blocked()
    return {"list": "amastan", "domains": domains, "count": len(domains)}


@router.post("/dns/block")
async def dns_block_add(
    body: DnsBlockRequest,
    principal: Identity = Depends(require_role("admin")),
):
    """Add a domain to the Amastan denylist and refresh Blocky."""
    _ = principal
    if not await store.dns_blocking_active():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="dns_blocking_disabled",
        )
    list_name = (body.list or "amastan").strip() or "amastan"
    if list_name != "amastan":
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="only list=amastan supported")
    try:
        added = await store.add_block(body.domain)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    try:
        await blocky_client.refresh_lists()
    except Exception as exc:
        logger.warning("blocky refresh after add failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="blocky_unavailable",
        ) from exc
    bump_dns_block("add" if added else "add_noop")
    domain_n = store.normalize_domain(body.domain)
    if added and config.FF_CORRELATOR_ENABLED:
        try:
            from ..correlation import events as corr_events

            await corr_events.emit_event(
                kind="dns.block",
                host=domain_n,
                qname=domain_n,
                site=getattr(config, "CASE_ASSEMBLY_SITE_ID", None),
                summary=f"DNS block {domain_n}",
                source_type="live",
            )
        except Exception:
            pass
    return {"ok": True, "domain": domain_n, "list": list_name, "added": added}


@router.delete("/dns/block")
async def dns_block_remove(
    principal: Identity = Depends(require_role("admin")),
    domain: str = Query(..., min_length=1, max_length=253),
    list: str = Query(default="amastan", max_length=64),
):
    """Remove a domain from the Amastan denylist and refresh Blocky."""
    _ = principal
    if not await store.dns_blocking_active():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="dns_blocking_disabled",
        )
    list_name = (list or "amastan").strip() or "amastan"
    if list_name != "amastan":
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="only list=amastan supported")
    try:
        removed = await store.remove_block(domain)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    try:
        await blocky_client.refresh_lists()
    except Exception as exc:
        logger.warning("blocky refresh after delete failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="blocky_unavailable",
        ) from exc
    bump_dns_block("delete" if removed else "delete_noop")
    return {
        "ok": True,
        "domain": store.normalize_domain(domain),
        "list": list_name,
        "removed": removed,
    }


@router.get("/dns/status")
async def dns_status(principal: Identity = Depends(require_role("auditor"))):
    """Blocky reachability + block count (does not affect /ready). Prefer /api/v1/admin/dns/status."""
    _ = principal
    up = await blocky_client.ping_blocky()
    domains = await store.list_blocked()
    op_mode = await store.get_operator_mode()
    active = await store.dns_blocking_active()
    if not active:
        st = "not_configured"
    elif not up:
        st = "degraded"
    else:
        st = "enforcing"
    out: dict[str, Any] = {
        "blocky_up": up,
        "ff_dns_blocking_enabled": bool(config.FF_DNS_BLOCKING_ENABLED),
        "operator_mode": op_mode,
        "configured": active,
        "status": st,
        "api_url": config.BLOCKY_API_URL,
        "block_count": len(domains),
        "list": "amastan",
        "claims": {
            "guaranteed_dns_filtering": False,
            "ready_coupled_to_blocky": False,
            "auto_enable": False,
        },
    }
    return out
