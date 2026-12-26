"""Admin API: on-demand Remote Browser Isolation (Goblin hop) sessions with duration."""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator

from . import config, database
from .admin_rate_limit import with_write_limit
from .audit_chain import write_audit_entry
from .auth import Identity, require_role
from .classifier_io import list_rbi_images, sanitize_url_for_logging
from .modules import require_module
from .rbi import engine as rbi_engine
from .rbi_service import (
    PURPOSE_ADMIN,
    count_active_sessions,
    create_tracked_rbi_session,
    destroy_tracked_rbi_session,
    is_tor_workspace_name,
    reconcile_active_sessions_with_goblin,
    require_rbi_collection,
    serialize_rbi_session,
)

logger = logging.getLogger(__name__)

router = APIRouter(dependencies=[require_module("rbi")])

_URL_RE_SCHEME = ("http", "https")


class RbiCreateRequest(BaseModel):
    url: str | None = Field(default=None, max_length=2048)
    image_id: str | None = Field(default=None, max_length=64)
    browser: str | None = Field(default=None, max_length=32)
    duration_minutes: int | None = Field(default=None, ge=5, le=1440)

    @field_validator("url")
    @classmethod
    def _normalize_url(cls, v: str | None) -> str | None:
        if v is None:
            return None
        raw = v.strip()
        if not raw:
            return None
        if "://" not in raw:
            raw = f"https://{raw}"
        parsed = urlparse(raw)
        if parsed.scheme not in _URL_RE_SCHEME or not parsed.netloc:
            raise ValueError("url must be an absolute http(s) URL")
        return raw


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


async def _audit(principal: Identity, action: str, details: dict) -> None:
    await write_audit_entry(
        database.admin_audit_collection,
        database.admin_audit_meta_collection,
        {
            "user_id": principal.user_id,
            "tenant_id": _tenant(principal),
            "action": action,
            "details": details,
        },
    )


def _images_from_overview(overview: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for img in overview.get("images") or []:
        if not isinstance(img, dict):
            continue
        iid = str(img.get("id") or img.get("image_id") or "")
        if iid not in {"firefox", "brave", "chrome"}:
            continue
        if is_tor_workspace_name(str(img.get("label") or img.get("friendly_name") or iid)):
            continue
        out.append(
            {
                "image_id": iid,
                "friendly_name": str(img.get("label") or img.get("friendly_name") or iid),
                "name": iid,
                "digest": img.get("digest"),
                "pulled": bool(img.get("pulled")),
            }
        )
    return out


@router.get("/admin/rbi/status")
async def rbi_status(
    principal: Identity = Depends(require_role("admin_or_soc")),
):
    """Availability, capacity, and workspace images for the RBI tool."""
    _ = principal
    require_rbi_collection()
    error: str | None = None
    available = False
    active = await count_active_sessions()
    max_sessions = rbi_engine.rbi_max_sessions()
    remaining = max(0, max_sessions - active)
    images: list[dict] = []
    # Honesty: same proven gate as overview (defaults off until proof VM).
    filtered_claim = bool(getattr(config, "RBI_GATEWAY_POLICY_PROVEN", False))
    try:
        overview = await rbi_engine.overview()
        available = bool(overview.get("available", True))
        filtered_claim = bool(overview.get("filtered", filtered_claim))
        max_sessions = rbi_engine.rbi_max_sessions()
        active = await count_active_sessions()
        remaining = max(0, max_sessions - active)
        images = await list_rbi_images()
    except rbi_engine.RbiCapacityError:
        error = "rbi_capacity"
        available = True
    except rbi_engine.RbiForbiddenError:
        error = "rbi_forbidden"
    except rbi_engine.RbiUnavailableError:
        error = "rbi_unavailable"
    except Exception:
        logger.warning("RBI status overview failed", exc_info=True)
        error = "rbi_unavailable"

    if not images and available:
        try:
            images = await list_rbi_images()
        except Exception:
            pass
        browser_names = {"firefox", "chrome", "brave", "edge", "chromium"}
        filtered: list[dict] = []
        for img in images:
            friendly = str(img.get("friendly_name") or img.get("name") or "")
            low = friendly.lower()
            if is_tor_workspace_name(friendly):
                continue
            if low not in browser_names and not any(b in low for b in browser_names):
                continue
            filtered.append(
                {
                    "image_id": img.get("image_id"),
                    "friendly_name": friendly,
                    "name": img.get("name"),
                }
            )
        images = filtered

    return {
        "engine": "goblin",
        "filtered": filtered_claim,
        "available": available,
        "error": error,
        "active_sessions": active,
        "active": active,
        "max_sessions": max_sessions,
        "remaining_capacity": remaining,
        "remaining": remaining,
        "default_duration_minutes": int(config.RBI_DEFAULT_MINUTES),
        "max_duration_minutes": int(config.RBI_MAX_MINUTES),
        "inspect_duration_minutes": int(getattr(config, "RBI_INSPECT_MINUTES", 20)),
        "user_max_duration_minutes": int(getattr(config, "RBI_USER_MAX_MINUTES", 30)),
        "images": images,
        **_goblin_hold_fields(available, error),
    }


def _goblin_hold_fields(available: bool, error: str | None) -> dict[str, Any]:
    """W9 Goblin hold bell: while the remote browser does not answer (not a refusal), a Goblin hold that
    amastan-stack-up recorded is named for the page (advice only: rbi/goblin_hold.py; same as the bell).
    RULING (CTO) W9 HOLD-BELL OWN_STOP: a hold that could not stop this stack's own Goblin is named while it
    answers too (the old one may still run)."""
    if error == "rbi_forbidden":
        return {}
    from .rbi.goblin_hold import CAUSE, own_stop_failed, read_goblin_hold

    hold = read_goblin_hold()
    if hold is None or (available and not own_stop_failed(hold)):
        return {}
    return {
        "cause": CAUSE,
        "hold": {
            "reason": hold["reason"],
            "since": hold["since"],
            "admin_steps": hold["admin_steps"],
            "support_steps": hold["support_steps"],
            "own_stop": hold["own_stop"],
        },
    }


@router.get("/admin/rbi/isolate/capacity-plan")
async def isolate_capacity_plan(principal: Identity = Depends(require_role("auditor"))) -> dict[str, Any]:
    """X1: planning view vs today's Goblin cap (read-only)."""
    _ = principal
    from .isolate.capacity import plan_capacity, read_host_resources

    try:
        res = read_host_resources()
    except OSError as exc:
        raise HTTPException(status_code=503, detail=f"host resources unreadable: {type(exc).__name__}") from exc
    return {
        "engine": "goblin",
        "rbi_max_sessions": rbi_engine.rbi_max_sessions(),
        "host": {"mem_available_mib": res.mem_available_mib, "cpu_count": res.cpu_count, "load1": res.load1},
        "tiers": [plan_capacity(res, tier=t) for t in ("interactive", "safe_view")],
        "honesty": (
            "Planning view for Amastan Isolate (not live). Goblin hop is the isolation engine."
        ),
    }


@router.get("/admin/rbi/sessions")
async def rbi_sessions_list(
    include_destroyed: bool = False,
    purpose: str | None = None,
    principal: Identity = Depends(require_role("admin_or_soc")),
):
    require_rbi_collection()
    # pf21-rbi-leak: end rows whose Goblin container is gone before listing.
    await reconcile_active_sessions_with_goblin()
    filt: dict[str, Any] = {}
    if not include_destroyed:
        filt["status"] = "active"
    if purpose:
        filt["purpose"] = purpose.strip()
    roles = {str(x).strip() for x in (principal.roles or []) if str(x).strip()}
    if not (roles & {"superadmin", "admin"}):
        filt["tenant_id"] = _tenant(principal)
    cur = database.rbi_sessions_collection.find(filt).sort("created_at", -1).limit(100)
    rows = await cur.to_list(length=100)
    return {"sessions": [serialize_rbi_session(r) for r in rows]}


@router.post("/admin/rbi/sessions", status_code=status.HTTP_201_CREATED)
async def rbi_sessions_create(
    req: RbiCreateRequest,
    principal: Identity = Depends(with_write_limit("admin")),
):
    duration = int(req.duration_minutes or config.RBI_DEFAULT_MINUTES)
    duration = max(5, min(duration, int(config.RBI_MAX_MINUTES)))
    session = await create_tracked_rbi_session(
        url=req.url,
        duration_minutes=duration,
        purpose=PURPOSE_ADMIN,
        created_by=principal.user_id,
        tenant_id=_tenant(principal),
        requester_user_id=principal.user_id,
        image_id=req.image_id,
        browser=req.browser,
    )
    await _audit(
        principal,
        "rbi.session.create",
        {
            "kasm_id": session.get("kasm_id"),
            "rbi_session_id": session.get("rbi_session_id"),
            "purpose": PURPOSE_ADMIN,
            "image_name": session.get("image_name"),
            "duration_minutes": duration,
            "target_url": sanitize_url_for_logging(req.url) if req.url else None,
        },
    )
    return session


@router.delete("/admin/rbi/sessions/{kasm_id}")
async def rbi_sessions_destroy(
    kasm_id: str,
    principal: Identity = Depends(with_write_limit("admin")),
):
    result = await destroy_tracked_rbi_session(kasm_id, reason="admin")
    await _audit(
        principal,
        "rbi.session.destroy",
        {"kasm_id": kasm_id, "rbi_destroy_ok": result.get("rbi_destroy_ok")},
    )
    return result