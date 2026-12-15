"""Offline appliance update status / start API (W4-U).

Superadmin only. Audit via ``guarded_admin_change``. Host apply/rollback is
invoked through an injectable runner (production: ``amastan update``).

Pre-checks match Go ``update.SharedPreCheck`` (backup ≤ 30 min, health, disk via
host, licence, CA, HA peer, edition via host): a probe that cannot run refuses
(fail closed). Console/CLI use the Go implementation; this module mirrors the
checklist for the HTTP entry point and the host Apply re-runs SharedPreCheck.
"""

from __future__ import annotations

import json
import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from .admin_audit_chain import guarded_admin_change
from .auth import Identity
from .rbac import require_role
from . import database
from .pilot.agent_package import _appliance_ca_status

logger = logging.getLogger(__name__)

router = APIRouter(tags=["update"])

# CTO ruling: N = 30 minutes.
BACKUP_MAX_AGE_SECONDS = 30 * 60
PINNED_COSIGN_PUB = "/etc/amastan/release/cosign.pub"
UPDATE_ROOT = Path("/var/lib/amastan/update")
DEFAULT_UPDATE_BIN = "/usr/local/bin/amastan"

# Test-only overrides (set via setters — never plain production env; P4).
_state_path_override: Path | None = None
_update_bin_override: str | None = None

# Injectable host runner: tests replace this. Never a product "test mode" switch.
HostRunner = Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]]
_host_runner: HostRunner | None = None


def set_host_runner_for_test(runner: HostRunner | None) -> None:
    """Unit tests only — replace the host apply/rollback runner."""
    global _host_runner
    _host_runner = runner


def set_state_path_for_test(path: Path | None) -> None:
    """Unit tests only — relocate state.json without a product env switch."""
    global _state_path_override
    _state_path_override = path


def set_update_bin_for_test(path: str | None) -> None:
    """Unit tests only — relocate amastan binary without a product env switch."""
    global _update_bin_override
    _update_bin_override = path


class StartBody(BaseModel):
    path: str = Field(..., min_length=1, description="Bundle directory already under /var/lib/amastan/update/")
    action: str = Field("apply", pattern="^(apply|verify)$")


class RollbackBody(BaseModel):
    confirm: bool = False


def _state_path() -> Path:
    if _state_path_override is not None:
        return _state_path_override
    return UPDATE_ROOT / "state.json"


def _update_bin() -> str:
    if _update_bin_override:
        return _update_bin_override
    return DEFAULT_UPDATE_BIN


def _read_state() -> dict[str, Any]:
    path = _state_path()
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {"phase": "idle"}
    except OSError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, detail="update state unreadable") from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, detail="update state corrupt") from exc
    if not isinstance(doc, dict):
        return {"phase": "idle"}
    return doc


async def _latest_backup_age_seconds() -> tuple[bool, float | None]:
    coll = getattr(database, "backups_meta_collection", None)
    if coll is None:
        # Probe cannot run → fail closed.
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail="Make a configuration backup first (or one taken in the last 30 minutes). Nothing was changed.",
        )
    try:
        doc = await coll.find_one({}, sort=[("created_at", -1)])
    except Exception as exc:  # noqa: BLE001 — refuse closed
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail=f"backup probe failed: {exc}. Nothing was changed.",
        ) from exc
    if not doc:
        return False, None
    created = doc.get("created_at")
    if isinstance(created, datetime):
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        age = time.time() - created.timestamp()
        return True, age
    if isinstance(created, (int, float)):
        return True, time.time() - float(created)
    return False, None


async def _licence_ok() -> tuple[bool, str]:
    try:
        from .licensing.guard import get_license_context
        from .licensing.schema import LicenseStatus

        ctx = await get_license_context()
        if ctx.status in (LicenseStatus.ACTIVE, LicenseStatus.GRACE):
            return True, ctx.status.value
        return False, ctx.status.value
    except Exception as exc:  # noqa: BLE001 — refuse closed
        return False, str(exc)


async def _health_ok() -> tuple[bool, str]:
    """Require process /health (Redis+Mongo) and dataplane Envoy /ready (edge_ready)."""
    try:
        r = database.redis_client
        if r is None:
            return False, "redis missing"
        await r.ping()
    except Exception as exc:  # noqa: BLE001
        return False, f"redis: {exc}"
    try:
        client = getattr(database, "mongo_client", None)
        if client is None:
            return False, "mongo missing"
        await client.admin.command("ping")
    except Exception as exc:  # noqa: BLE001
        return False, f"mongo: {exc}"
    envoy_a = (os.getenv("DASHBOARD_ENVOY_A_ADMIN") or "http://envoy-a:9901").rstrip("/")
    try:
        async with httpx.AsyncClient(timeout=2.0) as http:
            resp = await http.get(f"{envoy_a}/ready")
            if resp.status_code >= 400:
                return False, "envoy-a not ready"
    except Exception as exc:  # noqa: BLE001
        return False, f"envoy-a probe failed: {exc}"
    return True, "ok"


async def _ha_peer_ok() -> tuple[bool, str]:
    layout = (os.getenv("SWG_LAYOUT") or "").strip().lower()
    if not layout:
        return False, "SWG_LAYOUT unreadable"
    if layout in ("standard", "lite"):
        return True, "n/a"
    envoy_b = (os.getenv("DASHBOARD_ENVOY_B_ADMIN") or "http://envoy-b:9901").rstrip("/")
    try:
        async with httpx.AsyncClient(timeout=2.0) as http:
            resp = await http.get(f"{envoy_b}/ready")
            if resp.status_code >= 400:
                return False, "envoy-b /ready not green"
    except Exception as exc:  # noqa: BLE001
        return False, f"envoy-b probe failed: {exc}"
    return True, "envoy-b ready"


async def run_shared_prechecks() -> None:
    """Refuse start when any SharedPreCheck probe fails — no host writes.

    Mirrors Go ``update.SharedPreCheck`` for the API entry point; host Apply
    re-runs the same gate. A probe that cannot run refuses (fail closed).
    """
    ok, age = await _latest_backup_age_seconds()
    if not ok:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail="Make a configuration backup first (or one taken in the last 30 minutes). Nothing was changed.",
        )
    assert age is not None
    if age > BACKUP_MAX_AGE_SECONDS:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail="Make a configuration backup first (or one taken in the last 30 minutes). Nothing was changed.",
        )
    try:
        ca_ok, ca_msg = _appliance_ca_status()
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status.HTTP_409_CONFLICT, detail=f"CA probe failed: {exc}") from exc
    if not ca_ok:
        raise HTTPException(status.HTTP_409_CONFLICT, detail=f"CA not usable: {ca_msg}")
    lic_ok, lic_msg = await _licence_ok()
    if not lic_ok:
        raise HTTPException(status.HTTP_409_CONFLICT, detail=f"licence refused: {lic_msg}")
    health_ok, health_msg = await _health_ok()
    if not health_ok:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail=f"The appliance is not healthy enough to update ({health_msg}). Nothing was changed.",
        )
    ha_ok, ha_msg = await _ha_peer_ok()
    if not ha_ok:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail=f"HA peer not ready: {ha_msg}. Nothing was changed.",
        )


# Back-compat name used by older tests / imports.
run_sidecar_prechecks = run_shared_prechecks


def _confine_update_path(path: str) -> str:
    """Path must sit under the update upload root: no symlink, no ``..``.

    When the path already exists it must be a non-symlink directory (bundle tree).
    Missing paths are allowed through so the host verify can refuse; we never
    follow symlinks into or out of the upload root.
    """
    p = Path(path)
    if ".." in p.parts:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail="path refuses ..")
    text = str(p)
    if not (text == str(UPDATE_ROOT) or text.startswith(str(UPDATE_ROOT) + "/")):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            detail="path must be under /var/lib/amastan/update/",
        )
    # Refuse any symlink component that already exists under the update tree.
    cur = Path("/")
    for part in p.parts[1:]:
        cur = cur / part
        try:
            if cur.is_symlink():
                raise HTTPException(status.HTTP_400_BAD_REQUEST, detail="path refuses symlinks")
        except HTTPException:
            raise
        except OSError:
            break
    if p.exists():
        if p.is_symlink() or not p.is_dir():
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                detail="path must be a non-symlink directory under /var/lib/amastan/update/",
            )
    return text


async def _default_host_runner(action: str, body: dict[str, Any]) -> dict[str, Any]:
    """Best-effort local CLI invoke; tests replace this."""
    import asyncio

    bin_path = _update_bin()
    if action == "apply":
        argv = [bin_path, "update", "apply", body["path"], "--json"]
    elif action == "verify":
        argv = [bin_path, "update", "verify", body["path"], "--json"]
    elif action == "precheck":
        argv = [bin_path, "update", "precheck", body["path"], "--json"]
    elif action == "rollback":
        argv = [bin_path, "update", "rollback", "--json"]
    else:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail="unknown action")
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await proc.communicate()
    return {
        "exit": proc.returncode,
        "stdout": stdout.decode("utf-8", errors="replace"),
        "stderr": stderr.decode("utf-8", errors="replace"),
    }


@router.get("/api/update/status")
async def update_status(principal: Identity = Depends(require_role("superadmin"))) -> dict[str, Any]:
    """Current update phase + installed version (superadmin)."""
    _ = principal
    st = _read_state()
    version = (os.getenv("AMASTAN_PRODUCT_IMAGE_TAG") or "").strip() or "unknown"
    release_version = (os.getenv("AMASTAN_RELEASE_VERSION") or "").strip() or st.get("last_applied_version")
    return {
        "phase": st.get("phase") or "idle",
        "installed_image_tag": version,
        "installed_release_version": release_version,
        "previous_version": st.get("previous_version"),
        "task_id": st.get("task_id"),
        "pinned_key": PINNED_COSIGN_PUB,
        "backup_max_age_seconds": BACKUP_MAX_AGE_SECONDS,
        "agent_apply": False,  # round 2: never apply agent
        "honest_ha": "peer carries traffic if healthy; never zero downtime",
    }


@router.post("/api/update/start")
async def update_start(
    body: StartBody,
    request: Request,
    principal: Identity = Depends(require_role("superadmin")),
) -> dict[str, Any]:
    """Pre-check then start verify/apply on the host (superadmin).

    Pre-check refuse still writes an audit row (started → failed) and makes no
    host apply writes.
    """
    path = _confine_update_path(body.path)

    async def perform() -> dict[str, Any]:
        await run_shared_prechecks()
        runner = _host_runner or _default_host_runner
        return await runner(body.action, {"path": path})

    out = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id,
        action="update.start",
        started_details={"path": path, "update_action": body.action},
        perform=perform,
        completed_details=lambda r: {"exit": r.get("exit"), "update_action": body.action},
    )
    if int(out.get("exit", 1)) != 0:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail=(out.get("stderr") or out.get("stdout") or "update refused").strip()[:500],
        )
    return {"ok": True, "result": out, "agent_deferred": True}


@router.post("/api/update/rollback")
async def update_rollback(
    body: RollbackBody,
    request: Request,
    principal: Identity = Depends(require_role("superadmin")),
) -> dict[str, Any]:
    """Start rollback to the one previous slot (superadmin)."""
    if not body.confirm:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail="confirm required")

    async def perform() -> dict[str, Any]:
        runner = _host_runner or _default_host_runner
        return await runner("rollback", {})

    out = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id,
        action="update.rollback",
        started_details={"confirm": True},
        perform=perform,
        completed_details=lambda r: {"exit": r.get("exit")},
    )
    if int(out.get("exit", 1)) != 0:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail=(out.get("stderr") or out.get("stdout") or "rollback refused").strip()[:500],
        )
    return {"ok": True, "result": out}
