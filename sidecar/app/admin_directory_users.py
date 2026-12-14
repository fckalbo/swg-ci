"""
Directory users: Keycloak realm user list (read), LDAP sync status, and LDAP full sync (admin).
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Callable, Coroutine

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, status

from . import config, database
from .admin_audit_chain import append_admin_audit_entry
from .admin_keycloak_ldap import (
    SSO_OFF_DETAIL,
    KeycloakUnreachable,
    _cfg_first,
    _kc_configured,
    _last_sync_iso_from_component,
    _list_user_storage_components,
    _master_token,
    _pick_ldap_component,
    keycloak_unreachable,
    require_sso_on,
    sso_off,
)
from .auth import Identity, require_role

logger = logging.getLogger(__name__)

router = APIRouter()


def _kc_http_client(*, timeout_sec: float = 8.0) -> httpx.AsyncClient:
    """Return a Keycloak-only httpx client (tests patch this separately from the global client)."""
    return httpx.AsyncClient(timeout=httpx.Timeout(timeout_sec))


_RATE_KEY_PREFIX = "dir_users_rate:"
_SYNC_COOLDOWN_PREFIX = "dir_users_sync_cooldown:"
_SYNC_PROGRESS_PREFIX = "dir_users_sync_in_progress:"


class _KeycloakListBreaker:
    """Lightweight breaker for Keycloak list-user HTTP calls (fail-fast, no long hangs)."""

    def __init__(self) -> None:
        """Initialize breaker state (closed)."""
        self._failures = 0
        self._open_until = 0.0
        self._lock = asyncio.Lock()

    def reset_for_tests(self) -> None:
        """Reset failure count and open window (unit tests)."""
        self._failures = 0
        self._open_until = 0.0

    async def run(self, factory: Callable[[], Coroutine[Any, Any, Any]], *, timeout_sec: float = 8.0) -> Any:
        """Execute ``factory()`` with timeout; open circuit after repeated failures."""
        async with self._lock:
            now = time.monotonic()
            if now < self._open_until:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Keycloak directory is temporarily unavailable (circuit open). Try again shortly.",
                )
        # W2-PF6: not reachable (refused, unresolved, timed out) is 503; an error answer stays 502.
        try:
            out = await asyncio.wait_for(factory(), timeout=timeout_sec)
        except asyncio.TimeoutError:
            await self._on_failure()
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Keycloak directory request timed out.",
            ) from None
        except KeycloakUnreachable:
            await self._on_failure()
            raise
        except httpx.TransportError as exc:
            await self._on_failure()
            raise keycloak_unreachable(exc) from exc
        except httpx.HTTPError as exc:
            await self._on_failure()
            logger.warning("Keycloak directory HTTP error: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Keycloak directory is unreachable or returned an error.",
            ) from exc
        async with self._lock:
            self._failures = 0
        return out

    async def _on_failure(self) -> None:
        """Increment failure count and open the circuit for 30s after three failures."""
        async with self._lock:
            self._failures += 1
            if self._failures >= 3:
                self._open_until = time.monotonic() + 30.0


kc_list_breaker = _KeycloakListBreaker()


def _tenant(principal: Identity) -> str:
    """Normalize the JWT tenant id for audit/redis keys (defaults to ``global``)."""
    return (principal.tenant_id or "global").strip() or "global"


def _mask_email_for_auditor(email: str) -> str:
    """Redact an email address for auditor-role directory listings."""
    if not email or "@" not in email:
        return "***"
    local, _, domain = email.partition("@")
    domain = domain or ""
    if not local:
        return f"***@{domain}"
    return f"{local[0]}***@{domain}"


def _should_mask_emails(principal: Identity) -> bool:
    """Return whether directory list responses should mask email fields."""
    if not config.DIRECTORY_EMAIL_MASKING:
        return False
    roles = {str(x).strip() for x in (principal.roles or []) if str(x).strip()}
    if roles & {"superadmin", "admin", "policy_editor"}:
        return False
    return "auditor" in roles


def _user_source(u: dict[str, Any]) -> str:
    """Classify a Keycloak user as ``LDAP`` or ``Local`` from federation metadata."""
    if u.get("federationLink"):
        return "LDAP"
    for fi in u.get("federatedIdentities") or []:
        if not isinstance(fi, dict):
            continue
        pid = str(fi.get("identityProvider") or "").lower()
        if "ldap" in pid:
            return "LDAP"
    return "Local"


def _serialize_user(u: dict[str, Any], *, mask_email: bool) -> dict[str, Any]:
    """Map a Keycloak user JSON object to the console directory row shape."""
    fn = str(u.get("firstName") or "").strip()
    ln = str(u.get("lastName") or "").strip()
    full = f"{fn} {ln}".strip() or str(u.get("username") or "")
    email = str(u.get("email") or "")
    if mask_email and email:
        email = _mask_email_for_auditor(email)
    return {
        "username": str(u.get("username") or ""),
        "full_name": full,
        "email": email,
        "source": _user_source(u),
        "enabled": bool(u.get("enabled", True)),
    }


async def _enforce_rate_limit(sub: str) -> None:
    """Per-user Redis rate limit (10 requests per second) for directory list API."""
    r = database.redis_client
    if r is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate limiting temporarily unavailable",
        )
    key = f"{_RATE_KEY_PREFIX}{sub}"
    try:
        from .redis_rate_limit import redis_rate_limit_count

        n = await redis_rate_limit_count(key, 1)
    except Exception:
        logger.error("Directory users rate-limit Redis error", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate limiting temporarily unavailable",
        )
    if n > 10:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Directory users rate limit exceeded (10 requests per second).",
        )


@router.get("/admin/directory/users")
async def directory_users_list(
    principal: Identity = Depends(require_role("directory_reader")),
    search: str = Query("", max_length=256),
    first: int = Query(0, ge=0),
    page_max: int = Query(50, ge=1, le=100, alias="max"),
):
    """Paginated Keycloak realm user list with optional search and LDAP last-sync hint."""
    require_sso_on()
    if not _kc_configured():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Keycloak admin not configured",
        )
    q = (search or "").strip()
    if q and len(q) < 3:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="search must be empty or at least 3 characters",
        )
    page_size = min(page_max, config.DIRECTORY_USERS_MAX_PAGE)
    await _enforce_rate_limit(principal.user_id or "anonymous")

    mask = _should_mask_emails(principal)

    async def _fetch_users() -> list[dict[str, Any]]:
        """Call Keycloak Admin API ``GET /users`` with pagination params."""
        async with _kc_http_client() as client:
            token = await _master_token(client)
            url = f"{config.KEYCLOAK_ADMIN_URL}/admin/realms/{config.KEYCLOAK_REALM}/users"
            params: dict[str, Any] = {
                "briefRepresentation": "true",
                "first": first,
                "max": page_size + 1,
            }
            if q:
                params["search"] = q
            r = await client.get(
                url,
                params=params,
                headers={"Authorization": f"Bearer {token}"},
                timeout=httpx.Timeout(8.0),
            )
            if r.status_code >= 400:
                logger.warning("Keycloak list users failed: %s %s", r.status_code, r.text[:400])
                raise httpx.HTTPStatusError("kc users", request=r.request, response=r)
            data = r.json()
            return data if isinstance(data, list) else []

    raw = await kc_list_breaker.run(_fetch_users)

    last_sync: str | None = None
    try:
        async with _kc_http_client() as client:
            token = await _master_token(client)
            comps = await _list_user_storage_components(client, token)
            last_sync = _last_sync_iso_from_component(_pick_ldap_component(comps))
    except Exception as exc:
        logger.info("directory users: could not read last_sync metadata: %s", exc)

    has_more = len(raw) > page_size
    page = raw[:page_size]
    items = [_serialize_user(u, mask_email=mask) for u in page if isinstance(u, dict)]
    return {
        "items": items,
        "has_more": has_more,
        "first": first,
        "max": page_size,
        "last_sync": last_sync,
    }


async def trigger_keycloak_ldap_full_sync(*, tenant: str) -> None:
    """Trigger Keycloak LDAP ``triggerFullSync`` with cooldown and progress flags."""
    require_sso_on()
    if not _kc_configured():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Keycloak admin not configured",
        )
    r = database.redis_client
    cooldown_key = f"{_SYNC_COOLDOWN_PREFIX}{tenant}"
    progress_key = f"{_SYNC_PROGRESS_PREFIX}{tenant}"
    if r:
        if await r.get(cooldown_key):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"LDAP sync cooldown active ({config.DIRECTORY_SYNC_COOLDOWN_SECONDS // 60} minutes between syncs).",
            )
    try:
        if r:
            await r.setex(progress_key, 120, "1")
        async with _kc_http_client(timeout_sec=60.0) as client:
            token = await _master_token(client)
            comps = await _list_user_storage_components(client, token)
            ldap = _pick_ldap_component(comps)
            if not ldap or not ldap.get("id"):
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="No LDAP user storage provider found for this realm.",
                )
            cid = str(ldap["id"])
            sync_url = (
                f"{config.KEYCLOAK_ADMIN_URL}/admin/realms/{config.KEYCLOAK_REALM}/user-storage/{cid}/sync"
            )
            try:
                resp = await client.post(
                    sync_url,
                    params={"action": "triggerFullSync"},
                    headers={"Authorization": f"Bearer {token}"},
                )
            except httpx.TransportError as exc:
                raise keycloak_unreachable(exc) from exc
            if resp.status_code >= 400:
                logger.warning("Keycloak LDAP sync failed: %s %s", resp.status_code, resp.text[:500])
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail="Keycloak rejected or failed LDAP full sync.",
                )
        if r:
            await r.setex(cooldown_key, config.DIRECTORY_SYNC_COOLDOWN_SECONDS, "1")
    finally:
        if r:
            await r.delete(progress_key)


@router.get("/admin/directory/sync-status")
async def directory_sync_status(principal: Identity = Depends(require_role("admin"))):
    """Return LDAP sync progress, last sync, saved OU policy, and last drift.

    SSO off: 200 with ``sso_enabled: false`` and the saved policy/snapshot, without Keycloak.
    """
    sso_on = not sso_off()
    if sso_on and not _kc_configured():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Keycloak admin not configured",
        )
    tenant = _tenant(principal)
    in_progress = False
    if database.redis_client:
        v = await database.redis_client.get(f"{_SYNC_PROGRESS_PREFIX}{tenant}")
        in_progress = bool(v)
    last_sync: str | None = None
    if sso_on:
        try:
            async with _kc_http_client() as client:
                token = await _master_token(client)
                comps = await _list_user_storage_components(client, token)
                ldap = _pick_ldap_component(comps)
                last_sync = _last_sync_iso_from_component(ldap)
        except HTTPException:
            raise
        except Exception as exc:
            logger.warning("directory sync-status Keycloak error: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Could not read LDAP sync status from Keycloak.",
            ) from exc
    extras: dict[str, Any] = {}
    try:
        from .directory_sync.service import status_extras

        extras = await status_extras(tenant)
    except Exception:
        logger.info("directory sync-status extras unavailable", exc_info=True)
    body: dict[str, Any] = {"in_progress": in_progress, "last_sync": last_sync, **extras}
    if not sso_on:
        body.update(sso_enabled=False, detail=SSO_OFF_DETAIL)
    return body


@router.post("/admin/directory/ldap-sync")
async def directory_ldap_sync(principal: Identity = Depends(require_role("admin"))):
    """Trigger Keycloak LDAP ``triggerFullSync`` with cooldown and progress flags."""
    tenant = _tenant(principal)
    await trigger_keycloak_ldap_full_sync(tenant=tenant)
    if database.admin_audit_collection is not None and database.admin_audit_meta_collection is not None:
        await append_admin_audit_entry(
            database.admin_audit_collection,
            meta_coll=database.admin_audit_meta_collection,
            user_id=principal.user_id,
            tenant_id=tenant,
            action="directory_ldap_sync",
            details={"realm": config.KEYCLOAK_REALM},
        )
    return {"status": "ok", "detail": "LDAP full sync triggered"}
