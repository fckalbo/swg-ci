"""Admin preferences: appliance SSH mode + operator password (via host-agent)."""

from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, model_validator

from . import database
from .audit_chain import write_audit_entry
from .auth import Identity
from .host_agent_client import host_agent_request
from .rbac import require_role

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/admin/preferences", tags=["preferences-ssh"])


class SshModeBody(BaseModel):
    mode: str = Field(..., pattern="^(off|readonly|breakglass)$")
    hours: float = Field(default=2.0, ge=0.25, le=24.0)


class SshPasswordBody(BaseModel):
    password: str = Field(..., min_length=8, max_length=256)
    confirm_password: str = Field(..., min_length=8, max_length=256)
    current_password: str | None = Field(default=None, max_length=256)

    @model_validator(mode="after")
    def _confirm_matches(self) -> SshPasswordBody:
        if self.password != self.confirm_password:
            raise ValueError("password confirmation does not match")
        return self


class SshBundleBody(BaseModel):
    """A vendor break-glass bundle: the .json file and its detached .sig file, as text."""

    bundle: str = Field(..., min_length=2, max_length=8192)
    signature: str = Field(..., min_length=1, max_length=256)


def _bundle_audit_fields(raw: str) -> dict[str, str]:
    """case_id / appliance_id / not_after as written in the (not yet verified) bundle, for the audit entry."""
    try:
        doc = json.loads(raw)
    except ValueError:
        return {"parse": "invalid-json"}
    if not isinstance(doc, dict):
        return {"parse": "not-an-object"}
    out: dict[str, str] = {}
    for key in ("case_id", "appliance_id", "not_after"):
        value = doc.get(key)
        if isinstance(value, str):
            out[key] = value[:128]
    return out


def _propagate_agent_4xx(exc: Exception, fallback: str) -> None:
    """Forward the agent's 4xx detail (R1 refuses modes and passwords it does not support)."""
    resp = getattr(exc, "response", None)
    if resp is None:
        return
    status = getattr(resp, "status_code", None)
    if isinstance(status, int) and 400 <= status < 500:
        detail: Any = fallback
        try:
            data = resp.json()
            detail = data.get("detail", detail)
        except Exception:
            detail = (getattr(resp, "text", None) or detail)[:200]
        raise HTTPException(status_code=status, detail=detail) from exc


@router.get("/ssh")
async def get_ssh(principal: Identity = Depends(require_role("admin"))) -> dict[str, Any]:
    _ = principal
    try:
        return await host_agent_request("GET", "/v1/ssh/status")
    except Exception as exc:
        logger.warning("ssh status unavailable: %s", exc)
        raise HTTPException(status_code=503, detail="host-agent SSH status unavailable") from exc


@router.put("/ssh")
async def put_ssh(
    body: SshModeBody, principal: Identity = Depends(require_role("admin"))
) -> dict[str, Any]:
    if database.admin_audit_collection is not None and database.admin_audit_meta_collection is not None:
        await write_audit_entry(
            database.admin_audit_collection,
            database.admin_audit_meta_collection,
            {
                "user_id": principal.user_id,
                "tenant_id": (principal.tenant_id or "global").strip() or "global",
                "action": "ssh.mode",
                "details": {"mode": body.mode, "hours": body.hours},
            },
        )
    try:
        return await host_agent_request(
            "PUT",
            "/v1/ssh/mode",
            json={"mode": body.mode, "hours": body.hours},
        )
    except HTTPException:
        raise
    except Exception as exc:
        _propagate_agent_4xx(exc, "ssh mode rejected")
        logger.warning("ssh mode set failed: %s", exc)
        raise HTTPException(status_code=503, detail="host-agent SSH mode unavailable") from exc


@router.post("/ssh/password")
async def post_ssh_password(
    body: SshPasswordBody, principal: Identity = Depends(require_role("admin"))
) -> dict[str, Any]:
    _ = principal
    payload: dict[str, Any] = {
        "password": body.password,
        "confirm_password": body.confirm_password,
    }
    if body.current_password is not None:
        payload["current_password"] = body.current_password
    try:
        return await host_agent_request(
            "POST",
            "/v1/ssh/password",
            json=payload,
        )
    except HTTPException:
        raise
    except Exception as exc:
        # Propagate host-agent 4xx detail (wrong current password, confirm mismatch).
        _propagate_agent_4xx(exc, "password rotate rejected")
        logger.warning("ssh password rotate failed: %s", exc)
        raise HTTPException(status_code=503, detail="host-agent password rotate unavailable") from exc


@router.post("/ssh/bundle")
async def post_ssh_bundle(
    body: SshBundleBody, principal: Identity = Depends(require_role("superadmin"))
) -> dict[str, Any]:
    """R1: open vendor support access with a bundle the customer uploaded.

    The host agent verifies it (vendor signature, this appliance's id, window,
    one use only) exactly like ``amastan-breakglass install``; the sidecar only
    records who uploaded what and forwards the two files.
    """
    if database.admin_audit_collection is None or database.admin_audit_meta_collection is None:
        raise HTTPException(status_code=503, detail="audit store unavailable")
    await write_audit_entry(
        database.admin_audit_collection,
        database.admin_audit_meta_collection,
        {
            "user_id": principal.user_id,
            "tenant_id": (principal.tenant_id or "global").strip() or "global",
            "action": "ssh.breakglass_bundle",
            "details": _bundle_audit_fields(body.bundle),
        },
    )
    try:
        return await host_agent_request(
            "POST",
            "/v1/ssh/bundle",
            json={"bundle": body.bundle, "signature": body.signature},
            timeout=60.0,
        )
    except HTTPException:
        raise
    except Exception as exc:
        _propagate_agent_4xx(exc, "support bundle refused")
        logger.warning("ssh bundle install failed: %s", exc)
        raise HTTPException(status_code=503, detail="host-agent support access unavailable") from exc
