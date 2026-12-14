"""Admin API for edge policy snapshot status and rebuild."""

from __future__ import annotations

import asyncio
import time

from fastapi import APIRouter, Depends, Query

from ..async_runtime import create_tracked_task
from ..auth import Identity, require_role
from .snapshot_builder import build_edge_policy_snapshot, read_snapshot_status

router = APIRouter()

_SYNC_REBUILD_WAIT_SECONDS = 240.0
_SYNC_REBUILD_POLL_SECONDS = 1.5


def _principal_tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


@router.get("/admin/edge-policy/status")
async def edge_policy_status(
    principal: Identity = Depends(require_role("auditor")),
):
    """Return current snapshot manifest and file paths."""
    status = read_snapshot_status()
    status["tenant_id"] = _principal_tenant(principal)
    return status


@router.post("/admin/edge-policy/rebuild")
async def edge_policy_rebuild(
    principal: Identity = Depends(require_role("policy_editor")),
    sync: bool = Query(default=False, description="Wait for rebuild to finish before responding"),
):
    """Queue or run a snapshot rebuild from Redis whitelist/blocklist sets."""
    tenant = _principal_tenant(principal)

    async def _run() -> dict:
        return await build_edge_policy_snapshot(tenant)

    if sync:
        deadline = time.monotonic() + _SYNC_REBUILD_WAIT_SECONDS
        manifest: dict = {}
        while True:
            manifest = await _run()
            if not manifest.get("skipped"):
                break
            reason = str(manifest.get("reason") or "")
            if reason != "snapshot_build_lock_held":
                break
            if time.monotonic() >= deadline:
                break
            await asyncio.sleep(_SYNC_REBUILD_POLL_SECONDS)
        return {"status": "done", "tenant_id": tenant, **manifest}

    create_tracked_task(_run(), name=f"edge_policy_rebuild:{tenant}")
    return {"status": "queued", "tenant_id": tenant}
