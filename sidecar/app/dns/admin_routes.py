"""Admin Security → DNS APIs under /api/v1/admin/dns (M1 PR4).

Mutates still share store + Blocky refresh with /dns/block.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from .. import config
from ..auth import Identity, require_role
from ..modules import require_module
from . import blocky_client, store
from .metrics import bump_dns_block

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/v1/admin/dns",
    tags=["admin-dns"],
    dependencies=[require_module("dns")],
)


class DnsBlockRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=253)
    list: str = Field(default="amastan", max_length=64)


class DnsModeRequest(BaseModel):
    """R27-B: operator toggle — enforcing | off (requires admin + CLI --confirm)."""

    mode: str = Field(..., min_length=2, max_length=32)


@router.get("/status")
async def admin_dns_status(principal: Identity = Depends(require_role("auditor"))):
    """Blocky reachability + block count (does not affect /ready).

    PR30 + R27-B honesty: FF/operator off → not_configured; Blocky down → degraded;
    never couples /ready. Does not claim guaranteed DNS filtering.
    """
    _ = principal
    up = await blocky_client.ping_blocky()
    domains = await store.list_blocked()
    ff = bool(config.FF_DNS_BLOCKING_ENABLED)
    op_mode = await store.get_operator_mode()
    active = await store.dns_blocking_active()
    last_block_at = None
    try:
        meta = await store.last_block_meta()
        last_block_at = (meta or {}).get("last_block_at")
    except Exception:
        last_block_at = None
    if not active:
        status = "not_configured"
        honesty = (
            "DNS blocking not_configured — FF off and operator mode off. "
            "Use configure dns mode enforcing --confirm (operator-gated). "
            "Does not claim guaranteed DNS filtering. /ready stays independent of Blocky."
        )
    elif not up:
        status = "degraded"
        honesty = (
            "Blocky sensor unreachable — Admin shows degraded. "
            "Does not claim guaranteed DNS filtering. /ready stays independent of Blocky."
        )
    else:
        status = "enforcing"
        honesty = (
            "DNS block list active via Blocky refresh (operator mode or FF). "
            "Does not claim guaranteed DNS filtering. /ready stays independent of Blocky."
        )
    out: dict[str, Any] = {
        "blocky_up": up,
        "ff_dns_blocking_enabled": ff,
        "operator_mode": op_mode,
        "configured": active,
        "status": status,
        "api_url": config.BLOCKY_API_URL,
        "block_count": len(domains),
        "list": "amastan",
        "last_block_at": last_block_at,
        "honesty": honesty,
        "claims": {
            "guaranteed_dns_filtering": False,
            "ready_coupled_to_blocky": False,
            "auto_enable": False,
        },
    }
    return out


@router.put("/mode")
async def admin_dns_set_mode(
    body: DnsModeRequest,
    principal: Identity = Depends(require_role("admin")),
):
    """R27-B: set operator DNS mode (enforcing|off). Never auto-enable. Not guaranteed DNS."""
    _ = principal
    try:
        mode = await store.set_operator_mode(body.mode)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    active = await store.dns_blocking_active()
    return {
        "ok": True,
        "operator_mode": mode,
        "configured": active,
        "ff_dns_blocking_enabled": bool(config.FF_DNS_BLOCKING_ENABLED),
        "honesty": (
            "Operator DNS mode set. Does not claim guaranteed DNS filtering. "
            "Does not auto-enable. /ready stays independent of Blocky."
        ),
        "claims": {
            "guaranteed_dns_filtering": False,
            "ready_coupled_to_blocky": False,
            "auto_enable": False,
        },
    }


@router.get("/blocks")
async def admin_dns_blocks(principal: Identity = Depends(require_role("auditor"))):
    """List custom blocked domains (auditor+)."""
    _ = principal
    domains = await store.list_blocked()
    return {"list": "amastan", "domains": domains, "count": len(domains)}


@router.post("/block")
async def admin_dns_block_add(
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


@router.delete("/block")
async def admin_dns_block_remove(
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
