"""Per-tenant directory group → console role mapping (W4-R / C14).

Mappings are edited by superadmin only (audited). Effective console roles at
SSO sign-in / refresh = IdP console roles ∪ roles mapped from the verified
``groups`` claim. Unknown group names are stored but inert until mapped.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from .. import database
from ..admin_audit_chain import guarded_admin_change
from ..auth import CONSOLE_ROLES, Identity, console_roles_from_claims, require_role

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/admin/identity", tags=["console-role-map"])

# Keycloak ``oidc-group-membership-mapper`` claim name (access + ID token).
GROUPS_CLAIM = "groups"

_REDIS_KEY = "swg:identity:console_role_map:{tenant}"

HONESTY = (
    "Console roles can come from IdP realm roles and from directory groups mapped here. "
    "A mapping change takes effect at the next sign-in (or SSO token refresh). "
    "Not a new password system; Keycloak remains the identity provider."
)

MAPPABLE_ROLES = frozenset(CONSOLE_ROLES)


class MappingBody(BaseModel):
    group: str = Field(..., min_length=1, max_length=256)
    role: str = Field(..., min_length=1, max_length=64)
    confirm_superadmin: bool = False


class MappingDeleteBody(BaseModel):
    group: str = Field(..., min_length=1, max_length=256)


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


def _redis_key(tenant_id: str) -> str:
    return _REDIS_KEY.format(tenant=(tenant_id or "global").strip() or "global")


def groups_from_claims(claims: dict[str, Any] | None) -> list[str]:
    """Return group names only from a verified token claims dict (never headers)."""
    if not isinstance(claims, dict):
        return []
    raw = claims.get(GROUPS_CLAIM)
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for item in raw:
        g = str(item or "").strip()
        if g:
            out.append(g)
    return out


async def list_mappings(tenant_id: str) -> list[dict[str, Any]]:
    key = _redis_key(tenant_id)
    if database.redis_client is None:
        return []
    try:
        raw = await database.redis_client.get(key)
        if not raw:
            return []
        data = json.loads(raw if isinstance(raw, str) else raw.decode("utf-8", "ignore"))
        if not isinstance(data, list):
            return []
        return [m for m in data if isinstance(m, dict) and m.get("group") and m.get("role")]
    except Exception as exc:
        logger.debug("console_role_map list skipped: %s", exc)
        return []


async def _write_mappings(tenant_id: str, mappings: list[dict[str, Any]]) -> None:
    if database.redis_client is None:
        raise RuntimeError("redis_unavailable")
    await database.redis_client.set(
        _redis_key(tenant_id),
        json.dumps(mappings, sort_keys=True),
    )


async def upsert_mapping(
    *,
    tenant_id: str,
    group: str,
    role: str,
    actor: str,
    confirm_superadmin: bool = False,
) -> dict[str, Any]:
    g = (group or "").strip()
    r = (role or "").strip()
    if not g:
        raise ValueError("group required")
    if r not in MAPPABLE_ROLES:
        raise ValueError(f"role must be one of {sorted(MAPPABLE_ROLES)}")
    if r == "superadmin" and not confirm_superadmin:
        raise ValueError("confirm_superadmin required to map a group to superadmin")
    mappings = await list_mappings(tenant_id)
    now = datetime.now(timezone.utc).isoformat()
    row = {
        "group": g,
        "role": r,
        "updated_at": now,
        "actor": (actor or "operator")[:128],
        "superadmin_confirmed": bool(r == "superadmin" and confirm_superadmin),
    }
    mappings = [m for m in mappings if str(m.get("group") or "").lower() != g.lower()]
    mappings.append(row)
    await _write_mappings(tenant_id, mappings)
    return row


async def remove_mapping(*, tenant_id: str, group: str, actor: str) -> bool:
    g = (group or "").strip()
    if not g:
        raise ValueError("group required")
    mappings = await list_mappings(tenant_id)
    kept = [m for m in mappings if str(m.get("group") or "").lower() != g.lower()]
    if len(kept) == len(mappings):
        return False
    await _write_mappings(tenant_id, kept)
    _ = actor
    return True


async def mapped_roles_for_groups(tenant_id: str, groups: list[str]) -> list[str]:
    if not groups:
        return []
    want = {g.lower() for g in groups if g}
    mappings = await list_mappings(tenant_id)
    roles: list[str] = []
    for m in mappings:
        g = str(m.get("group") or "").strip()
        r = str(m.get("role") or "").strip()
        if g.lower() in want and r in MAPPABLE_ROLES:
            if r not in roles:
                roles.append(r)
    return roles


async def effective_console_roles(claims: dict[str, Any]) -> list[str]:
    """IdP console roles ∪ mapped roles from the verified groups claim."""
    idp = list(console_roles_from_claims(claims))
    tenant = str(claims.get("tenant_id") or "global").strip() or "global"
    groups = groups_from_claims(claims)
    mapped = await mapped_roles_for_groups(tenant, groups)
    out: list[str] = []
    for r in idp + mapped:
        if r in CONSOLE_ROLES and r not in out:
            out.append(r)
    return out


@router.get("/console-role-map")
async def get_console_role_map(principal: Identity = Depends(require_role("superadmin"))):
    mappings = await list_mappings(_tenant(principal))
    superadmin_maps = [m for m in mappings if m.get("role") == "superadmin"]
    ordinary = [m for m in mappings if m.get("role") != "superadmin"]
    return {
        "mappings": ordinary,
        "superadmin_mappings": superadmin_maps,
        "groups_claim": GROUPS_CLAIM,
        "effect": "next_sign_in",
        "honesty": HONESTY,
        "mappable_roles": sorted(MAPPABLE_ROLES),
    }


@router.put("/console-role-map")
async def put_console_role_map(
    body: MappingBody,
    request: Request,
    principal: Identity = Depends(require_role("superadmin")),
):
    tenant = _tenant(principal)

    async def perform() -> dict[str, Any]:
        try:
            row = await upsert_mapping(
                tenant_id=tenant,
                group=body.group,
                role=body.role,
                actor=str(principal.user_id or "operator"),
                confirm_superadmin=bool(body.confirm_superadmin),
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
        return row

    row = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant,
        action="console_role_map_upsert",
        started_details={"group": body.group.strip(), "role": body.role.strip()},
        perform=perform,
        completed_details=lambda out: {"group": out.get("group"), "role": out.get("role")},
    )
    return {
        "ok": True,
        "mapping": row,
        "effect": "next_sign_in",
        "honesty": HONESTY,
    }


@router.delete("/console-role-map")
async def delete_console_role_map(
    body: MappingDeleteBody,
    request: Request,
    principal: Identity = Depends(require_role("superadmin")),
):
    tenant = _tenant(principal)

    async def perform() -> bool:
        try:
            return await remove_mapping(
                tenant_id=tenant,
                group=body.group,
                actor=str(principal.user_id or "operator"),
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc

    removed = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant,
        action="console_role_map_remove",
        started_details={"group": body.group.strip()},
        perform=perform,
        completed_details=lambda ok: {"removed": bool(ok)},
    )
    if not removed:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="mapping_not_found")
    return {"ok": True, "effect": "next_sign_in", "honesty": HONESTY}
