"""Per-user console preferences and password change."""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Any

from .blocking_crypto import check_password, hash_password
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from . import config, database, login_throttle
from .admin_session import (
    cookie_settings,
    create_admin_session,
    forget_session_user,
    get_admin_session,
    remember_session_user,
    revoke_user_sessions,
)
from .async_runtime import run_blocking
from .auth import Identity
from .http_client_ip import console_client_ip
from .jwt_tokens import issue_access_token
from .rbac import require_role

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/user", tags=["user"])


DEFAULT_PREFERENCES: dict[str, Any] = {
    "theme": "light",
    "locale": "en-US",
    "dashboard_refresh_sec": 30,
}


SUPPORTED_LOCALES = frozenset({
    "en-US", "ar-SA", "fr-FR", "de-DE", "es-ES", "pt-BR", "ja-JP", "zh-Hans",
})


class UserPreferencesBody(BaseModel):
    """Partial update payload for console UI preferences."""

    theme: str | None = Field(None, description="light | dark")
    locale: str | None = Field(None, description="BCP-47 locale code for admin UI")
    dashboard_refresh_sec: int | None = Field(None, ge=0, le=3600)
    # W8C-2: dead (nothing reads it). Accepted and ignored for one release so an older Admin UI
    # still saves; never stored, and stripped from stored docs on read. Drop after r1.1.x.
    metric_cards: dict[str, bool] | None = None


class ChangePasswordBody(BaseModel):
    """Self-service password change for the authenticated console user."""

    current_password: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=12, max_length=128)


def _merge_prefs(stored: dict[str, Any] | None) -> dict[str, Any]:
    """Merge stored preferences with defaults, validating known keys."""
    out = dict(DEFAULT_PREFERENCES)
    if not stored:
        return out
    if stored.get("theme") in ("light", "dark"):
        out["theme"] = stored["theme"]
    elif stored.get("theme") == "system":
        out["theme"] = "light"
    loc = stored.get("locale")
    if isinstance(loc, str) and loc in SUPPORTED_LOCALES:
        out["locale"] = loc
    dr = stored.get("dashboard_refresh_sec")
    if dr in (0, 15, 30, 60):
        out["dashboard_refresh_sec"] = int(dr)
    # metric_cards (W8C-2): no longer returned, whatever is stored.
    return out


def _prefs_user(principal: Identity) -> str:
    """The row key: refuse sessions without a subject ("anonymous" would share one row)."""
    uid = str(getattr(principal, "user_id", "") or "")
    if uid in ("", "anonymous"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="no user id on this session")
    return uid


@router.get("/preferences")
async def get_preferences(principal: Identity = Depends(require_role("console"))):
    """Return merged UI preferences for the authenticated user (any console role)."""
    username = _prefs_user(principal)
    doc = await database.user_preferences_collection.find_one({"username": username})
    raw = doc.get("preferences") if doc else None
    return {"preferences": _merge_prefs(raw if isinstance(raw, dict) else None)}


@router.put("/preferences")
async def put_preferences(
    body: UserPreferencesBody,
    principal: Identity = Depends(require_role("console")),
):
    """Upsert UI preferences for the authenticated user (any console role)."""
    username = _prefs_user(principal)
    existing = await database.user_preferences_collection.find_one({"username": username})
    current = _merge_prefs((existing or {}).get("preferences") if existing else None)
    if body.theme is not None:
        if body.theme not in ("light", "dark"):
            raise HTTPException(status_code=400, detail="theme must be light or dark")
        current["theme"] = body.theme
    if body.locale is not None:
        if body.locale not in SUPPORTED_LOCALES:
            raise HTTPException(status_code=400, detail=f"locale must be one of: {', '.join(sorted(SUPPORTED_LOCALES))}")
        current["locale"] = body.locale
    if body.dashboard_refresh_sec is not None:
        if body.dashboard_refresh_sec not in (0, 15, 30, 60):
            raise HTTPException(status_code=400, detail="dashboard_refresh_sec must be 0, 15, 30, or 60")
        current["dashboard_refresh_sec"] = body.dashboard_refresh_sec
    # body.metric_cards: accepted and ignored (see UserPreferencesBody).

    now = datetime.now(timezone.utc)
    await database.user_preferences_collection.update_one(
        {"username": username},
        {
            "$set": {
                "username": username,
                "preferences": current,
                "updated_at": now,
            }
        },
        upsert=True,
    )
    return {"preferences": current}


@router.put("/change-password")
async def change_password(
    body: ChangePasswordBody,
    request: Request,
    response: Response,
    principal: Identity = Depends(require_role("auditor")),
):
    """Change the authenticated user's Mongo-stored password hash.

    W2-E review P2-2: the current-password check is throttled like a sign-in; a change bumps
    ``auth_epoch`` and ``auth_changed_at`` and ends every session of the account. The caller
    stays signed in: its session is replaced by a fresh one (new cookie, same sign-in time).
    """
    username = principal.user_id
    client_ip = await console_client_ip(request)
    try:
        await login_throttle.before_attempt(client_ip=client_ip, username=username)
    except login_throttle.AddressThrottled as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed sign-ins from this address; try again later",
            headers={"Retry-After": str(exc.retry_after)},
        ) from exc
    except Exception as exc:
        logger.warning("Password change rate-limit Redis error — failing closed", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication rate limit temporarily unavailable",
        ) from exc

    user = await database.admin_users_collection.find_one({"username": username})
    if not user:
        await login_throttle.record_failure(client_ip=client_ip, username=username)
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    ph = user.get("password_hash") or ""
    ok = await check_password(body.current_password, ph)
    if not ok:
        await login_throttle.record_failure(client_ip=client_ip, username=username)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Current password is incorrect")
    await login_throttle.record_success(client_ip=client_ip, username=username)

    from .password_policy import check_password_fields, validate_password

    if msg := check_password_fields(body.new_password, username):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=msg)

    # The caller's own session (cookie), read before the revocation below deletes it.
    current = None
    session_id = (request.cookies.get(config.ADMIN_SESSION_COOKIE_NAME) or "").strip()
    if config.ADMIN_SESSION_COOKIE and session_id:
        current = await get_admin_session(session_id)
        if not current or current.get("user_id") != username or current.get("method") != "local":
            current = None

    normalised = validate_password(body.new_password, username)
    new_hash = await hash_password(normalised)
    await database.admin_users_collection.update_one(
        {"username": username},
        {"$set": {"password_hash": new_hash, "auth_changed_at": time.time()}, "$inc": {"auth_epoch": 1}},
    )
    try:
        await revoke_user_sessions(username)
    except Exception:
        forget_session_user(username)
        logger.warning("Session revocation after password change failed for %s; auth_epoch check ends them", username, exc_info=True)

    if current is not None:
        fresh = await database.admin_users_collection.find_one({"username": username})
        if fresh:
            roles = [str(r) for r in (fresh.get("roles") or [])]
            tenant_id = (current.get("tenant_id") or "global").strip() or "global"
            try:
                from .console_security import two_step_signin_enabled

                # Re-issue with second_step only when the caller already had a session that
                # passed it (or two-step is off / not required for this role).
                roles_set = {str(r) for r in roles}
                needs = (await two_step_signin_enabled()) and bool(roles_set & {"admin", "superadmin"})
                epoch = int(fresh.get("auth_epoch") or 0)
                token = await run_blocking(
                    issue_access_token,
                    sub=username,
                    tenant_id=tenant_id,
                    roles=roles,
                    second_step=needs,
                    auth_epoch=epoch,
                )
                new_id, ttl = await create_admin_session(
                    jwt_token=token,
                    username=username,
                    tenant_id=tenant_id,
                    roles=roles,
                    auth_epoch=epoch,
                    method="local",
                    created_at=float(current["created_at"]),
                )
            except Exception:
                logger.warning("Fresh session after password change not issued for %s; sign in again", username, exc_info=True)
            else:
                remember_session_user(username, fresh)
                response.set_cookie(**cookie_settings(session_id=new_id, max_age=ttl))
    return {"status": "updated"}
