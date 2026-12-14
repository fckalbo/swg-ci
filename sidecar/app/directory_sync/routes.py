"""Thin FastAPI routes for OU browse, sync policy, and manual import."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from ..auth import Identity, require_role
from . import service
from .models import SyncPolicy

router = APIRouter()


class SyncPolicyBody(BaseModel):
    selected_ou_dns: list[str] = Field(default_factory=list)
    include_users: bool = True
    include_computers: bool = True
    include_groups: bool = False


class SyncNowBody(BaseModel):
    selected_ou_dns: list[str] | None = None
    include_users: bool = True
    include_computers: bool = True
    include_groups: bool | None = None


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


@router.get("/admin/directory/ous")
async def directory_ous(principal: Identity = Depends(require_role("admin"))) -> dict[str, Any]:
    """List organizational units and kept containers as a tree."""
    void = principal
    _ = void
    tree = await service.browse_ous()
    return {"items": [node.to_dict() for node in tree]}


@router.get("/admin/directory/sync-policy")
async def directory_sync_policy_get(principal: Identity = Depends(require_role("admin"))) -> dict[str, Any]:
    policy = await service.get_policy(_tenant(principal))
    return policy.to_dict()


@router.put("/admin/directory/sync-policy")
async def directory_sync_policy_put(
    body: SyncPolicyBody,
    principal: Identity = Depends(require_role("admin")),
) -> dict[str, Any]:
    bind_dn = ""
    try:
        bind = await service._load_federation_bind()
        bind_dn = str(bind.get("bind_dn") or "")
    except Exception:
        bind_dn = ""
    policy = await service.save_policy(
        _tenant(principal),
        SyncPolicy(
            selected_ou_dns=list(body.selected_ou_dns),
            include_users=body.include_users,
            include_computers=body.include_computers,
            include_groups=body.include_groups,
        ),
        bind_dn=bind_dn,
    )
    return policy.to_dict()


@router.post("/admin/directory/sync")
async def directory_sync_now(
    body: SyncNowBody,
    principal: Identity = Depends(require_role("admin")),
) -> dict[str, Any]:
    result = await service.sync_now(
        principal,
        selected_ou_dns=body.selected_ou_dns,
        include_users=body.include_users,
        include_computers=body.include_computers,
        include_groups=body.include_groups,
    )
    return {"status": "ok", **result.to_dict()}


@router.get("/admin/directory/groups")
async def directory_groups_list(
    principal: Identity = Depends(require_role("directory_reader")),
    limit: int = 500,
) -> dict[str, Any]:
    """Read-only AD group mirrors from directory_sync (G0a)."""
    items = await service.list_directory_groups(_tenant(principal), limit=limit)
    return {
        "items": items,
        "count": len(items),
        "honesty": (
            "AD group mirrors from Identity directory sync — read-only. "
            "Not ADUC; membership is not written back to Active Directory."
        ),
    }
