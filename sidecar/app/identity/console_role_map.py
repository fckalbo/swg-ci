"""Per-tenant directory group → console role mapping (W4-R / C14).

Mappings are edited by superadmin only (audited). Effective console roles at
SSO sign-in / refresh = IdP console roles ∪ roles mapped from the verified
``groups`` claim. Unknown group names are stored but inert until mapped.

W9-4 (identity-provider broker, design §4.3): a token with the verified ``identity_provider``
claim is brokered. It gets only the rows stored with ``provider == alias``, matched on its
``idp_groups`` claim with exact code points, never realm roles, never the ``groups`` claim, never
superadmin, and nothing while the provider is off in the console. Local / LDAP sign-in ignores
provider rows.
"""

from __future__ import annotations

import asyncio
import json
import logging
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from .. import database
from ..admin_audit_chain import guarded_admin_change
from ..auth import CONSOLE_ROLES, Identity, console_roles_from_claims, require_role

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/admin/identity", tags=["console-role-map"])

# Keycloak ``oidc-group-membership-mapper`` claim name (access + ID token).
GROUPS_CLAIM = "groups"
# W9-4 broker claims (admin-ui mappers ensured by keycloak-init).
BROKER_ALIAS_CLAIM = "identity_provider"
BROKER_GROUPS_CLAIM = "idp_groups"
BROKER_GROUPS_MAX = 200
BROKER_GROUP_MAX_CHARS = 256

_REDIS_KEY = "swg:identity:console_role_map:{tenant}"
# W9-4 R3d: one write lock for every role-map write and the provider purge. Realm-wide, not per
# tenant: the purge spans every tenant, and a per-tenant lock would leave a tenant without a key
# yet (its first PUT) outside it. The name is outside the ``console_role_map:*`` scan.
_WRITE_LOCK_KEY = "swg:identity:console_role_map_lock"
_WRITE_LOCK_TTL_SECONDS = 30
_WRITE_LOCK_WAIT_SECONDS = 5.0
_LOCK_RELEASE_LUA = """
if redis.call('get', KEYS[1]) == ARGV[1] then
  return redis.call('del', KEYS[1])
else
  return 0
end
"""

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
    provider: str | None = Field(default=None, max_length=32)


class MappingDeleteBody(BaseModel):
    group: str = Field(..., min_length=1, max_length=256)
    provider: str | None = Field(default=None, max_length=32)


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


def _provider_of(row: dict[str, Any]) -> str | None:
    p = row.get("provider")
    return str(p) if p else None


def _same_row(row: dict[str, Any], group: str, provider: str | None) -> bool:
    """Local rows match case-insensitively (unchanged); provider rows on exact code points."""
    if _provider_of(row) != provider:
        return False
    g = str(row.get("group") or "")
    if provider is None:
        return g.lower() == group.lower()
    return g == group


def _checked_provider(provider: str | None) -> str | None:
    if provider is None or provider == "":
        return None
    from ..admin_keycloak_broker import validate_alias

    return validate_alias(provider)


async def broker_configured_alias(tenant_id: str) -> str | None:
    """The alias of the configured company provider, or ``None`` (none, or one being removed).
    Raises ``RuntimeError`` when the broker store cannot be read (the route answers 503)."""
    from ..admin_keycloak_broker import configured_alias

    return await configured_alias(tenant_id)


async def broker_provider_enabled(tenant_id: str, alias: str) -> bool:
    """Is this provider configured and switched on in the console (Mongo intent)? Fails closed."""
    from ..admin_keycloak_broker import provider_enabled

    try:
        return await provider_enabled(tenant_id, alias)
    except Exception as exc:  # noqa: BLE001 — unreadable: no brokered roles
        logger.warning("broker provider state unreadable (%s): brokered roles withheld", type(exc).__name__)
        return False


def broker_groups_from_claims(claims: dict[str, Any]) -> list[str] | None:
    """``idp_groups`` as sent, or ``None`` when it breaks a cap (not a list, > 200 entries, an entry
    not a string or > 256 characters): the caller then grants nothing."""
    raw = claims.get(BROKER_GROUPS_CLAIM)
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > BROKER_GROUPS_MAX:
        return None
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str) or len(item) > BROKER_GROUP_MAX_CHARS:
            return None
        if item:
            out.append(item)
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


async def _read_mappings_strict(tenant_id: str) -> list[dict[str, Any]]:
    """For writes (R3d): a read or parse error raises ``RuntimeError`` instead of reading as no rows
    (a soft ``[]`` would let a write drop rows, or a purge miss them)."""
    if database.redis_client is None:
        raise RuntimeError("redis_unavailable")
    try:
        raw = await database.redis_client.get(_redis_key(tenant_id))
        if not raw:
            return []
        data = json.loads(raw if isinstance(raw, str) else raw.decode("utf-8", "ignore"))
    except Exception as exc:  # noqa: BLE001 — any read/parse error: refuse the write
        raise RuntimeError("console role mappings unreadable") from exc
    if not isinstance(data, list):
        raise RuntimeError("console role mappings unreadable")
    return [m for m in data if isinstance(m, dict) and m.get("group") and m.get("role")]


class _HeldLock:
    """Fencing (R3e): the holder re-checks its token immediately before a write that matters."""

    def __init__(self, client, token: str) -> None:
        self._client = client
        self._token = token

    async def ensure_held(self) -> None:
        try:
            value = await self._client.get(_WRITE_LOCK_KEY)
        except Exception as exc:  # noqa: BLE001 — cannot prove we hold it: write nothing
            raise RuntimeError("console role mappings temporarily unavailable; nothing was written") from exc
        if isinstance(value, bytes):
            value = value.decode("utf-8", "ignore")
        if value != self._token:
            raise RuntimeError("the console role mapping lock expired; nothing was written; try again")


@asynccontextmanager
async def role_map_write_lock():
    """Hold the role-map write lock (Redis SET NX with a token, compare-and-delete release, as the
    console-account lock). ``RuntimeError`` when Redis is missing or errors, or after 5 s waiting."""
    client = database.redis_client
    if client is None:
        raise RuntimeError("redis_unavailable")
    token = secrets.token_hex(16)
    deadline = time.monotonic() + _WRITE_LOCK_WAIT_SECONDS
    while True:
        try:
            got = await client.set(_WRITE_LOCK_KEY, token, ex=_WRITE_LOCK_TTL_SECONDS, nx=True)
        except Exception as exc:  # noqa: BLE001 — no lock, no write
            raise RuntimeError("console role mappings temporarily unavailable") from exc
        if got:
            break
        if time.monotonic() > deadline:
            raise RuntimeError("another console role mapping change is in progress; try again")
        await asyncio.sleep(0.05)
    try:
        yield _HeldLock(client, token)
    finally:
        try:
            await client.eval(_LOCK_RELEASE_LUA, 1, _WRITE_LOCK_KEY, token)
        except Exception:  # noqa: BLE001 — it expires on its own
            logger.warning("console role map lock not released (expires in %d s)", _WRITE_LOCK_TTL_SECONDS)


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
    provider: str | None = None,
) -> dict[str, Any]:
    g = (group or "").strip()
    r = (role or "").strip()
    prov = _checked_provider(provider)
    if not g:
        raise ValueError("group required")
    if r not in MAPPABLE_ROLES:
        raise ValueError(f"role must be one of {sorted(MAPPABLE_ROLES)}")
    if prov is not None and r == "superadmin":
        # Q3: no superadmin from any brokered group, confirmed or not.
        raise ValueError("a company sign-in group can never be mapped to superadmin")
    if r == "superadmin" and not confirm_superadmin:
        raise ValueError("confirm_superadmin required to map a group to superadmin")
    async with role_map_write_lock() as lock:
        # R3c/R3d: checked under the lock the provider purge holds, immediately before the write,
        # so a row can never land for a provider that is not (or no longer) the configured one.
        if prov is not None and prov != await broker_configured_alias(tenant_id):
            raise ValueError("provider: not the company sign-in provider configured here")
        return await _upsert_locked(lock, tenant_id, g, r, prov, actor, confirm_superadmin)


async def _upsert_locked(
    lock: _HeldLock, tenant_id: str, g: str, r: str, prov: str | None, actor: str, confirm_superadmin: bool
) -> dict[str, Any]:
    mappings = await _read_mappings_strict(tenant_id)
    now = datetime.now(timezone.utc).isoformat()
    row = {
        "group": g,
        "role": r,
        "updated_at": now,
        "actor": (actor or "operator")[:128],
        "superadmin_confirmed": bool(r == "superadmin" and confirm_superadmin),
    }
    if prov is not None:
        row["provider"] = prov
        row["label"] = f"{prov}/{g}"
    mappings = [m for m in mappings if not _same_row(m, g, prov)]
    mappings.append(row)
    await lock.ensure_held()  # R3e fencing: a lock that expired meanwhile writes nothing
    await _write_mappings(tenant_id, mappings)
    return row


async def remove_mapping(*, tenant_id: str, group: str, actor: str, provider: str | None = None) -> bool:
    g = (group or "").strip()
    prov = _checked_provider(provider)
    if not g:
        raise ValueError("group required")
    async with role_map_write_lock() as lock:
        mappings = await _read_mappings_strict(tenant_id)
        kept = [m for m in mappings if not _same_row(m, g, prov)]
        if len(kept) == len(mappings):
            return False
        await lock.ensure_held()
        await _write_mappings(tenant_id, kept)
    _ = actor
    return True


async def remove_provider_mappings(alias: str, *, then: Callable[[], Awaitable[Any]] | None = None) -> int:
    """W9-4 R3c/R3d: drop every row stored with ``provider == alias``, in every tenant (the provider
    is realm-wide), so re-creating the same alias revives nothing. Local rows and rows of other
    aliases stay. Every tenant is read strictly first, then written; any Redis or parse error
    raises ``RuntimeError`` before a write. ``then`` (the broker removal save) runs under the same
    write lock, after the token is re-checked (R3e), so no mapping write lands between the purge
    and the save."""
    async with role_map_write_lock() as lock:
        prefix = _REDIS_KEY.format(tenant="")
        plan: list[tuple[str, list[dict[str, Any]], int]] = []
        try:
            async for key in database.redis_client.scan_iter(match=prefix + "*", count=200):
                k = key.decode("utf-8", "ignore") if isinstance(key, bytes) else str(key)
                tenant = k[len(prefix):]
                if not tenant:
                    continue
                rows = await _read_mappings_strict(tenant)
                kept = [m for m in rows if _provider_of(m) != alias]
                if len(kept) != len(rows):
                    plan.append((tenant, kept, len(rows) - len(kept)))
        except RuntimeError:
            raise
        except Exception as exc:  # noqa: BLE001 — scan failed: nothing written
            raise RuntimeError("console role mappings unreadable") from exc
        for tenant, kept, _n in plan:
            await _write_mappings(tenant, kept)
        # R3e fencing: if the lock expired during the purge, a mapping write may have landed since;
        # then the removal is not saved (503). The provider stays, the operator retries, and the
        # retry's purge removes that row: nothing is left to revive.
        await lock.ensure_held()
        if then is not None:
            await then()
        return sum(n for _t, _k, n in plan)


async def mapped_roles_for_groups(tenant_id: str, groups: list[str]) -> list[str]:
    if not groups:
        return []
    want = {g.lower() for g in groups if g}
    mappings = await list_mappings(tenant_id)
    roles: list[str] = []
    for m in mappings:
        if _provider_of(m) is not None:
            continue  # provider rows never match a local / LDAP group
        g = str(m.get("group") or "").strip()
        r = str(m.get("role") or "").strip()
        if g.lower() in want and r in MAPPABLE_ROLES:
            if r not in roles:
                roles.append(r)
    return roles


async def broker_mapped_roles(tenant_id: str, alias: str, groups: list[str]) -> list[str]:
    """Roles of the rows stored for this provider whose group equals one of ``groups`` exactly."""
    want = set(groups)
    roles: list[str] = []
    for m in await list_mappings(tenant_id):
        r = str(m.get("role") or "").strip()
        if _provider_of(m) != alias or str(m.get("group") or "") not in want:
            continue
        if r in MAPPABLE_ROLES and r != "superadmin" and r not in roles:
            roles.append(r)
    return roles


async def effective_console_roles(claims: dict[str, Any]) -> list[str]:
    """IdP console roles ∪ mapped roles from the verified groups claim.

    Brokered tokens (``identity_provider`` set): only that provider's rows, never realm roles."""
    tenant = str(claims.get("tenant_id") or "global").strip() or "global"
    alias = claims.get(BROKER_ALIAS_CLAIM)
    if alias:
        if not isinstance(alias, str) or not await broker_provider_enabled(tenant, alias):
            return []
        groups = broker_groups_from_claims(claims)
        if not groups:
            return []
        return await broker_mapped_roles(tenant, alias, groups)
    idp = list(console_roles_from_claims(claims))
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
                provider=body.provider,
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
        started_details={"group": body.group.strip(), "role": body.role.strip(), "provider": body.provider},
        perform=perform,
        completed_details=lambda out: {"group": out.get("group"), "role": out.get("role"), "provider": out.get("provider")},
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
                provider=body.provider,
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
        started_details={"group": body.group.strip(), "provider": body.provider},
        perform=perform,
        completed_details=lambda ok: {"removed": bool(ok)},
    )
    if not removed:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="mapping_not_found")
    return {"ok": True, "effect": "next_sign_in", "honesty": HONESTY}
