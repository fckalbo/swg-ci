"""Operator CLI support APIs: admin sessions listing and config export."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from . import config, database
from .admin_session import SESSION_KEY_PREFIX
from .auth import Identity
from .backup_api import _config_public_snapshot
from .rbac import require_role

router = APIRouter(tags=["admin-ops"])


async def _scan_admin_sessions(limit: int = 200) -> list[dict[str, Any]]:
    if database.redis_client is None:
        raise HTTPException(status_code=503, detail="Redis unavailable")
    prefix = SESSION_KEY_PREFIX
    rows: list[dict[str, Any]] = []
    cursor = 0
    while True:
        cursor, keys = await database.redis_client.scan(cursor, match=f"{prefix}*", count=100)
        for key in keys:
            if len(rows) >= limit:
                return rows
            raw = await database.redis_client.get(key)
            ttl = await database.redis_client.ttl(key)
            sid = key.decode("utf-8", errors="replace").removeprefix(prefix) if isinstance(key, bytes) else str(key).removeprefix(prefix)
            row: dict[str, Any] = {
                "session_id_prefix": sid[:12] + "…" if len(sid) > 12 else sid,
                "ttl_seconds": int(ttl) if ttl is not None else -1,
            }
            if raw:
                try:
                    data = json.loads(raw)
                    if isinstance(data, dict):
                        row["username"] = data.get("username") or ""
                        row["tenant_id"] = data.get("tenant_id") or "global"
                        roles = data.get("roles")
                        row["roles"] = roles if isinstance(roles, list) else []
                except json.JSONDecodeError:
                    row["parse_error"] = True
            rows.append(row)
        if cursor == 0:
            break
    return rows


@router.get("/admin/sessions")
async def list_admin_sessions(
    principal: Identity = Depends(require_role("auditor")),
):
    """List active admin BFF sessions (opaque ids; JWT not exposed)."""
    _ = principal
    sessions = await _scan_admin_sessions()
    return {
        "count": len(sessions),
        "sessions": sessions,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/admin/export-config")
async def export_running_config(
    principal: Identity = Depends(require_role("superadmin")),
):
    """Export non-secret operational config for CLI ``show running-config``."""
    _ = principal
    snapshot: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tenant_id": getattr(principal, "tenant_id", "global") or "global",
        "sidecar": _config_public_snapshot(),
        "env_flags": {
            "WHITELIST_LOCAL_ENABLED": config.WHITELIST_LOCAL_ENABLED,
            "BLOCKLIST_LOCAL_ENABLED": getattr(config, "BLOCKLIST_LOCAL_ENABLED", False),
            "ADMIN_SESSION_COOKIE": config.ADMIN_SESSION_COOKIE,
            "OIDC_ISSUER_URL": config.OIDC_ISSUER_URL,
            "OIDC_CLIENT_ID": config.OIDC_CLIENT_ID,
        },
    }
    if database.redis_client is not None:
        try:
            info = await database.redis_client.info("memory")
            snapshot["redis_memory"] = {
                "used_memory_human": info.get("used_memory_human"),
                "used_memory_peak_human": info.get("used_memory_peak_human"),
            }
        except Exception:
            snapshot["redis_memory"] = {"error": "unavailable"}
    return snapshot
