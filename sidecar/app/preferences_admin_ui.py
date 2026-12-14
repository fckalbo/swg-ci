"""Admin preferences: Admin UI HTTPS scheme + HTTP hatch, and on R1 the Admin UI
name (via the host agent: lab host-agent, or amastan-agent on R1 images)."""

from __future__ import annotations

import logging
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, model_validator

from . import database
from .audit_chain import write_audit_entry
from .auth import Identity
from .host_agent_client import host_agent_request
from .rbac import require_role

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/admin/preferences", tags=["preferences-admin-ui"])


class AdminUiSchemeBody(BaseModel):
    scheme: str | None = Field(default=None, pattern="^(http|https)$")
    hatch_hours: float | None = Field(default=None, ge=0.25, le=24.0)
    confirm: bool = False

    @model_validator(mode="after")
    def _requires_action(self) -> AdminUiSchemeBody:
        if self.scheme is None and self.hatch_hours is None:
            raise ValueError("scheme or hatch_hours is required")
        return self


class AdminUiNameBody(BaseModel):
    # Empty removes the name: the Admin UI then answers on the management IP.
    # The agent validates the host name (amastan-cli stackenv.ValidAdminName).
    name: str = Field(default="", max_length=253, pattern=r"^[A-Za-z0-9.-]*$")


def _propagate_host_agent_error(exc: Exception) -> None:
    resp = getattr(exc, "response", None)
    if resp is not None:
        status = getattr(resp, "status_code", None)
        if isinstance(status, int) and 400 <= status < 500:
            detail: Any = "admin-ui scheme rejected"
            try:
                data = resp.json()
                detail = data.get("detail", detail)
            except Exception:
                detail = (getattr(resp, "text", None) or detail)[:200]
            raise HTTPException(status_code=status, detail=detail) from exc


async def _audit(principal: Identity, action: str, details: dict[str, Any]) -> None:
    await write_audit_entry(
        database.admin_audit_collection,
        database.admin_audit_meta_collection,
        {
            "user_id": principal.user_id,
            "tenant_id": (principal.tenant_id or "global").strip() or "global",
            "action": action,
            "details": details,
        },
    )


@router.get("/admin-ui")
async def get_admin_ui(principal: Identity = Depends(require_role("admin"))) -> dict[str, Any]:
    _ = principal
    try:
        return await host_agent_request("GET", "/v1/admin-ui/status")
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("admin-ui scheme status unavailable: %s", exc)
        raise HTTPException(status_code=503, detail="host-agent Admin UI scheme unavailable") from exc


@router.put("/admin-ui")
async def put_admin_ui(
    body: AdminUiSchemeBody, principal: Identity = Depends(require_role("admin"))
) -> dict[str, Any]:
    if database.admin_audit_collection is None or database.admin_audit_meta_collection is None:
        raise HTTPException(status_code=503, detail="audit store unavailable")
    payload = body.model_dump(exclude_none=True)
    await _audit(
        principal,
        "admin_ui.scheme",
        {
            "scheme": body.scheme,
            "hatch_hours": body.hatch_hours,
            "confirm": body.confirm,
        },
    )
    try:
        return await host_agent_request(
            "PUT",
            "/v1/admin-ui/scheme",
            json=payload,
            timeout=120.0,
        )
    except HTTPException:
        raise
    except httpx.HTTPStatusError as exc:
        _propagate_host_agent_error(exc)
        logger.warning("admin-ui scheme set failed: %s", exc)
        raise HTTPException(status_code=503, detail="host-agent Admin UI scheme unavailable") from exc
    except Exception as exc:
        _propagate_host_agent_error(exc)
        logger.warning("admin-ui scheme set failed: %s", exc)
        raise HTTPException(status_code=503, detail="host-agent Admin UI scheme unavailable") from exc


@router.put("/admin-ui/name")
async def put_admin_ui_name(
    body: AdminUiNameBody, principal: Identity = Depends(require_role("superadmin"))
) -> dict[str, Any]:
    """R1: change the Admin UI name. The agent replies before the stack restart
    (sidecar included) that applies it, so this answers 202 with the new address."""
    if database.admin_audit_collection is None or database.admin_audit_meta_collection is None:
        raise HTTPException(status_code=503, detail="audit store unavailable")
    await _audit(principal, "admin_ui.name", {"name": body.name})
    try:
        return await host_agent_request(
            "PUT",
            "/v1/admin-ui/name",
            json={"name": body.name},
            timeout=30.0,
        )
    except HTTPException:
        raise
    except Exception as exc:
        _propagate_host_agent_error(exc)
        logger.warning("admin-ui name set failed: %s", exc)
        raise HTTPException(status_code=503, detail="host-agent Admin UI name unavailable") from exc
