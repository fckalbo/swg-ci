"""Public auth router — BFF session cookies (R12) and optional legacy JSON JWT.

W2-E: sessions carry the account's ``auth_epoch`` and sign-in time (F-034); sign-in is
throttled per account, per browser address and globally (F-035, F-094, ``login_throttle``);
``POST /api/auth/sso-session`` gives SSO operators the same session cookie (F-081).
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import secrets
import time
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .. import admin_session, config, database, login_throttle
from ..admin_identity import log_admin_auth_attempt
from ..admin_session import (
    cookie_settings,
    create_admin_session,
    delete_admin_session,
    remember_session_user,
    resolve_identity_from_session_cookie,
)
from ..async_runtime import run_blocking
from ..auth import (
    _extract_identity_from_claims,
    _is_oidc_enabled,
    _load_jwt_public_key,
    verify_oidc_access_token,
)
from ..blocking_crypto import ConsoleAuthBusy, check_password, hash_password, run_console_auth
from ..http_client_ip import console_client_ip
from ..jwt_support import decode_local_service_jwt
from ..jwt_tokens import issue_access_token
from ..rbac import principal_has_required_role

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/auth", tags=["auth"])

_SSO_VERIFY_TIMEOUT_SECONDS = 8.0
# Unknown usernames are checked against this hash too, so timing does not tell which accounts
# exist (review P4-5). Made lazily with the same bcrypt cost as real hashes.
_dummy_password_hash: str | None = None
_ENROLL_PREFIX = "swg:totp_enroll:"
_REPLAY_PREFIX = "swg:totp_replay:"
_TOTP_ROLES = frozenset({"admin", "superadmin"})


async def _dummy_hash() -> str:
    global _dummy_password_hash
    if _dummy_password_hash is None:
        _dummy_password_hash = await hash_password(secrets.token_urlsafe(24))
    return _dummy_password_hash


class LoginRequest(BaseModel):
    """Credentials for password login or JWT refresh via ``existing_jwt``."""

    username: str | None = None
    password: str | None = None
    existing_jwt: str | None = None
    totp_code: str | None = None
    recovery_code: str | None = None


class TotpEnrollStartRequest(BaseModel):
    enrollment_token: str = Field(..., min_length=8, max_length=256)


class TotpEnrollConfirmRequest(BaseModel):
    enrollment_token: str = Field(..., min_length=8, max_length=256)
    totp_code: str = Field(..., min_length=6, max_length=16)


class TotpCompleteEnrollmentRequest(BaseModel):
    completion_token: str = Field(..., min_length=8, max_length=256)


class TotpRegenerateRecoveryRequest(BaseModel):
    totp_code: str = Field(..., min_length=6, max_length=16)


class ForcedPasswordChangeRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=12, max_length=128)
    totp_code: str | None = None
    recovery_code: str | None = None


class SsoSessionRequest(BaseModel):
    """OIDC tokens from the Admin UI callback, exchanged once for the session cookie.

    ``refresh_token`` stays server-side for the 5-minute IdP re-check (review P2-3); without it
    the SSO session lives ``ADMIN_SSO_RECHECK_SECONDS`` at most.
    """

    access_token: str = Field(..., min_length=1, max_length=16384)
    refresh_token: str | None = Field(None, min_length=1, max_length=16384)


def _resolve_login_body(body: LoginRequest) -> tuple[str, str | None, str | None]:
    """Return ``(mode, username, secret)`` where mode is ``jwt`` or ``password``."""
    if body.existing_jwt and body.existing_jwt.strip():
        return "jwt", None, body.existing_jwt.strip()
    u = (body.username or "").strip()
    p = body.password or ""
    if u and p:
        return "password", u, p
    raise HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        detail="Provide username+password or existing_jwt",
    )


async def _load_user(username: str) -> dict[str, Any] | None:
    return await database.admin_users_collection.find_one({"username": username})


def _requires_totp(user: dict[str, Any]) -> bool:
    roles = {str(r).strip() for r in (user.get("roles") or [])}
    return bool(roles & _TOTP_ROLES)


async def _totp_replay_store(username: str, code: str) -> bool:
    """Return True if this code was already accepted (replay).

    Uses Redis ``SET NX`` so two workers cannot both accept the same code. When the
    store is unavailable, fail closed (503) — never accept a code we cannot record.
    """
    if database.redis_client is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Try again; the second-step check is temporarily unavailable",
        )
    key = f"{_REPLAY_PREFIX}{username}:{code}"
    try:
        fresh = await database.redis_client.set(key, "1", ex=120, nx=True)
    except Exception as exc:
        logger.warning("TOTP replay store Redis error — failing closed", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Try again; the second-step check is temporarily unavailable",
        ) from exc
    return not bool(fresh)


async def _plain_totp_secret(user: dict[str, Any], username: str) -> str:
    """Decrypt the stored TOTP secret; migrate legacy cleartext on first use.

    If the wrapping key (JWT private key file) has changed, decrypt fails: answer 503
    with a plain recovery hint — never 500 (W2-F R2 P2).
    """
    from ..totp_crypto import decrypt_totp_secret, encrypt_totp_secret, is_encrypted

    stored = (user.get("totp_secret") or "").strip()
    if not stored:
        return ""
    try:
        plain = decrypt_totp_secret(stored)
    except Exception as exc:
        logger.warning("TOTP secret decrypt failed for %s (key rotated?)", username, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "The second step cannot be checked on this appliance "
                "(authenticator secrets cannot be unwrapped). "
                "On the appliance console, run: "
                "python scripts/identity/set_admin_password.py --username USER "
                "--password 'new-strong-password' --clear-totp"
            ),
        ) from exc
    if plain and not is_encrypted(stored):
        try:
            await database.admin_users_collection.update_one(
                {"username": username, "totp_secret": stored},
                {"$set": {"totp_secret": encrypt_totp_secret(plain)}},
            )
        except Exception:
            logger.warning("TOTP secret migrate-on-read failed for %s", username, exc_info=True)
    return plain


async def _store_enrollment_token(username: str) -> str:
    tok = secrets.token_urlsafe(24)
    if database.redis_client is None:
        raise HTTPException(status_code=503, detail="Session store temporarily unavailable")
    await database.redis_client.setex(f"{_ENROLL_PREFIX}{tok}", 600, username)
    return tok


async def _enrollment_username(token: str, *, consume: bool = False) -> str | None:
    if database.redis_client is None:
        return None
    key = f"{_ENROLL_PREFIX}{token.strip()}"
    raw = await database.redis_client.get(key)
    if not raw:
        return None
    if consume:
        await database.redis_client.delete(key)
    return str(raw)


async def _finish_totp_login(
    response: Response,
    *,
    user: dict[str, Any],
    username: str,
    client_ip: str,
) -> dict[str, Any]:
    await login_throttle.record_success(client_ip=client_ip, username=username)
    if user.get("disabled"):
        await log_admin_auth_attempt(username=username, success=False, source="api_auth_login", detail="locked")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is locked")
    roles = [str(r) for r in (user.get("roles") or [])]
    tenant_id = str(user.get("tenant_id") or "global").strip() or "global"
    epoch = int(user.get("auth_epoch") or 0)
    token = await run_console_auth(
        issue_access_token,
        sub=username,
        tenant_id=tenant_id,
        roles=roles,
        second_step=True,
        auth_epoch=epoch,
    )
    await log_admin_auth_attempt(username=username, success=True, source="api_auth_login", detail="password+totp")
    return await _issue_session_response(
        response,
        token=token,
        username=username,
        roles=roles,
        tenant_id=tenant_id,
        auth_epoch=epoch,
    )


def _decode_existing_jwt(token: str) -> dict[str, Any]:
    audience = config.JWT_AUDIENCE_ADMIN if config.JWT_REQUIRE_AUDIENCE else None
    issuer = config.JWT_ISSUER or None
    return decode_local_service_jwt(
        token,
        public_key_pem=_load_jwt_public_key(),
        options={"verify_exp": True, "verify_signature": True},
        audience=audience,
        issuer=issuer,
    )


def _login_user_payload(*, username: str, roles: list[str], tenant_id: str, user_id: str | None = None) -> dict[str, Any]:
    return {
        "user_id": user_id or username,
        "username": username,
        "roles": roles,
        "tenant_id": tenant_id,
    }


async def _issue_session_response(
    response: Response,
    *,
    token: str,
    username: str,
    roles: list[str],
    tenant_id: str,
    user_id: str | None = None,
    auth_epoch: int = 0,
    method: str = "local",
    created_at: float | None = None,
    token_ttl: int | None = None,
    sso_refresh_token: str | None = None,
    broker_alias: str | None = None,
) -> dict[str, Any]:
    """Store JWT in Redis and attach HttpOnly session cookie; omit token from JSON body.

    Local sign-ins re-read the account after the session is written: a reset, role change or lock
    that landed between the sign-in's read and its write drops the session (review P3-2).
    """
    if not config.ADMIN_SESSION_COOKIE:
        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_in": token_ttl if token_ttl is not None else config.LOGIN_ACCESS_TOKEN_TTL_SECONDS,
            "user": _login_user_payload(username=username, roles=roles, tenant_id=tenant_id, user_id=user_id),
        }
    created = admin_session._now() if created_at is None else float(created_at)
    try:
        session_id, ttl = await create_admin_session(
            jwt_token=token,
            username=username,
            tenant_id=tenant_id,
            roles=roles,
            user_id=user_id,
            auth_epoch=auth_epoch,
            method=method,
            created_at=created,
            sso_refresh_token=sso_refresh_token,
            broker_alias=broker_alias,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Sign-in too old; sign in again") from exc
    except Exception as exc:
        logger.warning("Admin session store write failed", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Session store temporarily unavailable",
        ) from exc
    if method == "local":
        uid = user_id or username
        try:
            now_doc = await _load_user(uid)
        except Exception as exc:
            await delete_admin_session(session_id, user_id=uid)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication store temporarily unavailable",
            ) from exc
        if not now_doc or now_doc.get("disabled") or int(now_doc.get("auth_epoch") or 0) != int(auth_epoch):
            await delete_admin_session(session_id, user_id=uid)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Account changed during sign-in; sign in again",
            )
        remember_session_user(uid, now_doc)
    response.set_cookie(**cookie_settings(session_id=session_id, max_age=ttl))
    user = _login_user_payload(username=username, roles=roles, tenant_id=tenant_id, user_id=user_id)
    user["method"] = method
    return {"session": True, "expires_in": ttl, "user": user}


async def _throttle_before(*, client_ip: str, username: str | None) -> None:
    """429 for a throttled address, wait out the account delay; Redis trouble fails closed (503)."""
    try:
        await login_throttle.before_attempt(client_ip=client_ip, username=username)
    except login_throttle.AddressThrottled as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed sign-ins from this address; try again later",
            headers={"Retry-After": str(exc.retry_after)},
        ) from exc
    except Exception as exc:
        logger.warning("Login rate-limit Redis error — failing closed", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication rate limit temporarily unavailable",
        ) from exc


async def _refresh_refusal(claims: dict[str, Any], user: dict[str, Any] | None) -> str | None:
    """Why an ``existing_jwt`` may not become a new session (F-034), or ``None``."""
    if not user:
        return "User no longer exists"
    if user.get("disabled"):
        return "Account is locked"
    iat = float(claims.get("iat") or 0)
    if time.time() - iat > config.ADMIN_SESSION_MAX_AGE_SECONDS:
        return "Sign-in too old; sign in again"
    # Password reset, role change or lock after this token was minted.
    if iat < float(user.get("auth_changed_at") or 0):
        return "Account changed since this token was issued; sign in again"
    # Local accounts that need a second step cannot exchange a bearer JWT for a session (P0-3).
    from ..console_security import two_step_signin_enabled

    if await two_step_signin_enabled() and _requires_totp(user):
        return "Two-step sign-in required; sign in with password and one-time code"
    return None


@router.post("/login")
async def login(body: LoginRequest, request: Request, response: Response):
    """Password or JWT refresh → BFF session cookie (default) or legacy bearer JSON."""
    mode, username, secret = _resolve_login_body(body)

    if mode == "jwt":
        try:
            claims = await run_console_auth(_decode_existing_jwt, secret)
        except ConsoleAuthBusy:
            raise
        except Exception as exc:
            await log_admin_auth_attempt(
                username="(jwt_refresh)",
                success=False,
                source="api_auth_login",
                detail=str(exc)[:200],
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid existing_jwt",
            ) from exc
        sub = str(claims.get("sub") or "")
        if not sub:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token missing sub")
        user = await _load_user(sub)
        refusal = await _refresh_refusal(claims, user)
        if refusal:
            await log_admin_auth_attempt(username=sub, success=False, source="api_auth_login", detail=f"jwt_refresh: {refusal}")
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=refusal)
        roles = [str(r) for r in (user.get("roles") or [])]
        tenant_id = str(claims.get("tenant_id") or "global")
        # A refresh never outlives the token it refreshes: the lifetime is not restarted.
        token_ttl = max(1, min(config.LOGIN_ACCESS_TOKEN_TTL_SECONDS, int(float(claims["exp"]) - time.time())))
        epoch = int(user.get("auth_epoch") or 0)
        token = await run_console_auth(
            issue_access_token,
            sub=sub,
            tenant_id=tenant_id,
            roles=roles,
            expires_seconds=token_ttl,
            auth_epoch=epoch,
        )
        await log_admin_auth_attempt(username=sub, success=True, source="api_auth_login", detail="jwt_refresh")
        return await _issue_session_response(
            response,
            token=token,
            username=sub,
            roles=roles,
            tenant_id=tenant_id,
            auth_epoch=epoch,
            created_at=float(claims.get("iat") or time.time()),
            token_ttl=token_ttl,
        )

    assert username is not None
    client_ip = await console_client_ip(request)
    await _throttle_before(client_ip=client_ip, username=username)

    try:
        user = await _load_user(username)
    except Exception as exc:
        logger.warning("Login user lookup failed for %s", username, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication store temporarily unavailable",
        ) from exc
    if not user:
        await check_password(secret, await _dummy_hash())  # same cost as a real check (P4-5)
        await login_throttle.record_failure(client_ip=client_ip, username=username)
        await log_admin_auth_attempt(
            username=username,
            success=False,
            source="api_auth_login",
            detail="unknown_user",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    ph = user.get("password_hash") or ""
    ok = await check_password(secret, ph)
    if not ok:
        await login_throttle.record_failure(client_ip=client_ip, username=username)
        await log_admin_auth_attempt(
            username=username,
            success=False,
            source="api_auth_login",
            detail="bad_password",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    if user.get("must_change_password"):
        await log_admin_auth_attempt(username=username, success=False, source="api_auth_login", detail="password_change_required")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="password_change_required")

    from ..console_security import two_step_signin_enabled
    from ..totp_auth import verify_totp

    two_step = await two_step_signin_enabled()
    needs_totp = two_step and _requires_totp(user)
    totp_code = (body.totp_code or "").strip()
    recovery_code = (body.recovery_code or "").strip()

    if not needs_totp:
        await login_throttle.record_success(client_ip=client_ip, username=username)
        if user.get("disabled"):
            await log_admin_auth_attempt(username=username, success=False, source="api_auth_login", detail="locked")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is locked")
        roles = [str(r) for r in (user.get("roles") or [])]
        tenant_id = str(user.get("tenant_id") or "global").strip() or "global"
        epoch = int(user.get("auth_epoch") or 0)
        token = await run_console_auth(
            issue_access_token,
            sub=username,
            tenant_id=tenant_id,
            roles=roles,
            auth_epoch=epoch,
        )
        await log_admin_auth_attempt(username=username, success=True, source="api_auth_login", detail="password")
        return await _issue_session_response(
            response,
            token=token,
            username=username,
            roles=roles,
            tenant_id=tenant_id,
            auth_epoch=epoch,
        )

    secret = await _plain_totp_secret(user, username)
    if not secret:
        deadline = float(user.get("totp_enroll_by") or 0)
        if deadline and time.time() > deadline:
            await log_admin_auth_attempt(
                username=username, success=False, source="api_auth_login", detail="totp_enroll_expired"
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Second-step enrolment window expired; ask a superadmin to reset the account",
            )
        enroll_tok = await _store_enrollment_token(username)
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"detail": "totp_enrollment_required", "enrollment_token": enroll_tok},
        )

    if not totp_code and not recovery_code:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="totp_required")

    ok = False
    if totp_code:
        # Claim the code slot only after a cryptographic match would be checked —
        # claim first with NX so a wrong code still occupies the window against replay of a
        # later-learned correct code in the same step; wrong codes also count in the throttle.
        replay = await _totp_replay_store(username, totp_code)
        if replay:
            await login_throttle.record_failure(client_ip=client_ip, username=username)
            await log_admin_auth_attempt(username=username, success=False, source="api_auth_login", detail="totp_replay")
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid one-time code")
        ok = verify_totp(secret, totp_code)
        if not ok:
            # Wrong code already reserved the replay key for this step window (DoS of one code);
            # still count toward the account/address throttle.
            pass
    elif recovery_code:
        from ..totp_auth import consume_recovery_code

        ok = await consume_recovery_code(username, recovery_code)
        if ok:
            user = await _load_user(username) or user
    if not ok:
        await login_throttle.record_failure(client_ip=client_ip, username=username)
        await log_admin_auth_attempt(username=username, success=False, source="api_auth_login", detail="bad_totp")
        # LABA-14: a correct authenticator code is refused when the appliance clock is off; say so.
        clock_hint = await _clock_hint_for_refused_code() if totp_code else None
        if clock_hint:
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED, content={"detail": "Invalid one-time code", **clock_hint}
            )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid one-time code")

    return await _finish_totp_login(response, user=user, username=username, client_ip=client_ip)



@router.get("/sign-in-options")
async def sign_in_options():
    """Public: whether host SSO is on for the console sign-in page.

    When ``SWG_SSO_ENABLED=0`` the console must not offer SSO, must not fall back to a
    baked Keycloak authority, and must not request ``/realms/``. When SSO is on, the
    console still offers local sign-in and shows an "identity service starting" notice
    until OpenID discovery succeeds.
    """
    sso_on = bool(getattr(config, "SWG_SSO_ENABLED", False))
    unknown = bool(getattr(config, "SWG_SSO_UNKNOWN", False))
    return {
        "sso_enabled": sso_on,
        "sso_unknown": unknown,
        "oidc_configured": sso_on and _is_oidc_enabled(),
        "host_setting": "SWG_SSO_ENABLED",
        "change_via": (
            "amastan-priv runtime-set SWG_SSO_ENABLED=0|1 && amastan-priv stack-restart"
        ),
        # Honest blast radius for Directory / Health copy (P3-2).
        "restart_impact": (
            "stack-restart re-runs amastan-stack-up (compose up -d). When SWG_SSO_ENABLED "
            "changes, sidecar, sidecar-a, and sidecar-b recreate (they list that env), and "
            "sidecar-c/sidecar-d usually recreate from env_file .env — console sessions end "
            "and admins sign in again. Turning SSO on also starts keycloak, keycloak-db, and "
            "keycloak-init; turning it off removes that trio. Browsing through the proxy may "
            "see a short interruption. Turning SSO off keeps the keycloak_pgdata volume; "
            "permanent removal is: docker volume rm <project>_keycloak_pgdata after the trio "
            "is gone."
        ),
    }


@router.post("/sso-session")
async def sso_session(body: SsoSessionRequest, request: Request, response: Response):
    """OIDC access token → the same HttpOnly session cookie as a local sign-in (F-081).

    The token is verified with the IdP keys (issuer, audience ``OIDC_CLIENT_ID``, expiry) and
    must be an access token issued to the Admin UI, with a subject, exchanged once (``jti``).
    Its realm roles map to console roles; none of them gives 403. The session is ``method=sso``;
    the access token is not kept, the refresh token stays server-side for the 5-minute re-check.
    """
    if not config.ADMIN_SESSION_COOKIE or not _is_oidc_enabled():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SSO sign-in is not enabled")
    client_ip = await console_client_ip(request)
    await _throttle_before(client_ip=client_ip, username=None)
    try:
        claims = await asyncio.wait_for(
            run_blocking(verify_oidc_access_token, body.access_token),
            timeout=_SSO_VERIFY_TIMEOUT_SECONDS,
        )
        await _claim_token_once(claims)
    except asyncio.TimeoutError as exc:
        logger.warning("SSO token verification timed out")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Identity provider check timed out",
        ) from exc
    except HTTPException:
        raise
    except Exception as exc:
        await login_throttle.record_failure(client_ip=client_ip, username=None)
        await log_admin_auth_attempt(
            username="(sso)", success=False, source="api_auth_sso_session", detail=str(exc)[:200]
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid SSO token") from exc
    await login_throttle.record_success(client_ip=client_ip, username=None)

    identity = _extract_identity_from_claims(claims)
    display = str(claims.get("preferred_username") or identity.user_id)
    broker_alias = claims.get("identity_provider") or None
    if broker_alias and not _broker_sign_in_is_fresh(claims):
        # W9-4 §6: a token minted from a Keycloak SSO session that outlived the cap (or whose
        # logout failed) keeps its old auth_time; only a new sign-in at the provider opens a session.
        await log_admin_auth_attempt(
            username=display, success=False, source="api_auth_sso_session", detail="broker_auth_time"
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Company sign-in is too old; sign in again at your company provider",
        )
    from ..identity.console_role_map import effective_console_roles

    roles = await effective_console_roles(claims)
    if not roles:
        await log_admin_auth_attempt(
            username=display, success=False, source="api_auth_sso_session", detail="no_console_role"
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="This SSO account has no console role")
    # SSO operators are not Mongo console accounts; session auth_epoch stays 0 and the
    # IdP re-check owns MFA. Embed 0 so a Bearer of this JWT still fails the account lookup.
    token = await run_console_auth(
        issue_access_token,
        sub=identity.user_id,
        tenant_id=identity.tenant_id,
        roles=roles,
        auth_epoch=0,
    )
    await log_admin_auth_attempt(username=display, success=True, source="api_auth_sso_session", detail="sso")
    return await _issue_session_response(
        response,
        token=token,
        username=display,
        user_id=identity.user_id,
        roles=roles,
        tenant_id=identity.tenant_id,
        method="sso",
        sso_refresh_token=body.refresh_token,
        broker_alias=str(broker_alias) if broker_alias else None,
    )


def _broker_sign_in_is_fresh(claims: dict[str, Any]) -> bool:
    """Brokered tokens need ``auth_time`` (an integer) younger than the brokered session cap."""
    raw = claims.get("auth_time")
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return False
    return admin_session._now() - float(raw) < config.ADMIN_SSO_BROKER_MAX_AGE_SECONDS


@router.get("/broker-sign-in")
async def broker_sign_in_state():
    """Public: the company sign-in button (W9-4 §4.1). From MongoDB only, no network call.

    ``reachable`` is the last Test's result (``reachable_source: last_test``), never a live probe.
    ``authorize`` carries the authorize parameters the console passes through unchanged. No issuer,
    client id or secret.
    """
    from ..admin_keycloak_broker import public_sign_in_state

    return await public_sign_in_state()


async def _claim_token_once(claims: dict[str, Any]) -> None:
    """One exchange per access token (review P3-4): remember its ``jti`` until it expires.

    Raises:
        ValueError: the token was exchanged already. Redis errors propagate (503 upstream).
    """
    jti = str(claims.get("jti") or "")
    if not jti:
        return
    left = max(1, int(float(claims.get("exp") or 0) - time.time()))
    key = "swg:sso_jti:" + hashlib.sha256(jti.encode()).hexdigest()[:32]
    try:
        fresh = await database.redis_client.set(key, "1", ex=left, nx=True)
    except Exception as exc:
        logger.warning("SSO token reuse check failed (Redis)", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Session store temporarily unavailable",
        ) from exc
    if not fresh:
        raise ValueError("token already exchanged")


@router.get("/session-check", status_code=status.HTTP_204_NO_CONTENT)
async def session_check(request: Request) -> Response:
    """nginx ``auth_request`` gate for ``/grafana/`` (F-061): 204, 401 or 403, no body, no cookie.

    Admin UI session cookie only (no Bearer / Basic). Role admin or superadmin: Grafana's Viewer
    reads every log stream and tenant, more than auditor / policy_editor may see in the Admin UI.
    Fails closed: a missing, expired or invalid session or a Redis outage is 401; a valid session
    with a lower role is 403 (nginx passes it on, so the browser is not sent back to sign-in).
    """
    try:
        identity = await resolve_identity_from_session_cookie(request)
    except HTTPException:
        # Tenant header mismatch on a valid session: treat as no session.
        identity = None
    if identity is None:
        return Response(status_code=status.HTTP_401_UNAUTHORIZED)
    if not principal_has_required_role(identity, "admin"):
        return Response(status_code=status.HTTP_403_FORBIDDEN)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/forced-password-change")
async def forced_password_change(body: ForcedPasswordChangeRequest, request: Request, response: Response):
    """Complete a mandatory password change after an admin reset (no prior session).

    Never issues a session on a password alone when the account needs a second step (P0-1).
    When already enrolled: verify the one-time code **before** committing the new password
    (R2 residual). When not yet enrolled: password first, then enrolment (with trail,
    notification and deadline). Temp password expires (default 24 h, hard cap 72 h).
    """
    from ..console_security import two_step_signin_enabled
    from ..password_policy import check_password_fields, validate_password
    from ..totp_auth import consume_recovery_code, verify_totp

    username = body.username.strip()
    client_ip = await console_client_ip(request)
    await _throttle_before(client_ip=client_ip, username=username)
    user = await _load_user(username)
    if not user or not user.get("must_change_password"):
        await login_throttle.record_failure(client_ip=client_ip, username=username)
        raise HTTPException(status_code=401, detail="Invalid username or password")
    expires_at = float(user.get("must_change_password_expires_at") or 0)
    if expires_at and time.time() > expires_at:
        await login_throttle.record_failure(client_ip=client_ip, username=username)
        raise HTTPException(status_code=401, detail="Invalid username or password")
    if msg := check_password_fields(body.new_password, username):
        raise HTTPException(status_code=422, detail=msg)
    if not await check_password(body.current_password, user.get("password_hash") or ""):
        await login_throttle.record_failure(client_ip=client_ip, username=username)
        raise HTTPException(status_code=401, detail="Invalid username or password")
    try:
        normalised = validate_password(body.new_password, username)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    two_step = await two_step_signin_enabled()
    needs_totp = two_step and _requires_totp(user)
    secret = await _plain_totp_secret(user, username) if needs_totp else ""
    totp_code = (body.totp_code or "").strip()
    recovery_code = (body.recovery_code or "").strip()

    if needs_totp and secret:
        # Enrolled: prove the second step before any password write.
        if not totp_code and not recovery_code:
            raise HTTPException(status_code=401, detail="totp_required")
        ok = False
        if totp_code:
            if await _totp_replay_store(username, totp_code):
                await login_throttle.record_failure(client_ip=client_ip, username=username)
                raise HTTPException(status_code=401, detail="Invalid one-time code")
            ok = verify_totp(secret, totp_code)
        elif recovery_code:
            ok = await consume_recovery_code(username, recovery_code)
            if ok:
                user = await _load_user(username) or user
        if not ok:
            await login_throttle.record_failure(client_ip=client_ip, username=username)
            raise HTTPException(status_code=401, detail="Invalid one-time code")

    new_hash = await hash_password(normalised)
    await database.admin_users_collection.update_one(
        {"username": username},
        {
            "$set": {
                "password_hash": new_hash,
                "auth_changed_at": time.time(),
                "must_change_password": False,
            },
            "$unset": {"must_change_password_expires_at": ""},
            "$inc": {"auth_epoch": 1},
        },
    )
    from .. import api_tokens as api_tokens_mod

    await api_tokens_mod.revoke_tokens_for_user(username)
    user = await _load_user(username) or user

    if needs_totp and not secret:
        # Not yet enrolled: password may change first; continue into enrolment.
        enroll_tok = await _store_enrollment_token(username)
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={
                "detail": "totp_enrollment_required",
                "enrollment_token": enroll_tok,
                "password_changed": True,
            },
        )
    return await _finish_totp_login(response, user=user, username=username, client_ip=client_ip)


@router.post("/totp/enroll")
async def totp_enroll_start(body: TotpEnrollStartRequest):
    """After password verification: return a new TOTP secret (text + otpauth URI).

    The enrolment token is short-lived, bound to one account, and usable only here /
    confirm-enrollment (never grants a session by itself).
    """
    from ..totp_auth import generate_totp_secret, otpauth_uri

    username = await _enrollment_username(body.enrollment_token, consume=False)
    if not username:
        raise HTTPException(status_code=401, detail="Invalid or expired enrollment token")
    if database.redis_client is None:
        raise HTTPException(status_code=503, detail="Session store temporarily unavailable")
    user = await _load_user(username)
    if not user:
        raise HTTPException(status_code=401, detail="User no longer exists")
    # Replacing an existing second step requires a superadmin reset (or a current code path).
    if (user.get("totp_secret") or "").strip():
        raise HTTPException(
            status_code=401,
            detail="Second step already enrolled; use a current code or ask a superadmin to reset",
        )
    tok = body.enrollment_token.strip()
    existing = await database.redis_client.get(f"{_ENROLL_PREFIX}secret:{tok}")
    if existing:
        secret = str(existing)
    else:
        secret = generate_totp_secret()
        await database.redis_client.setex(f"{_ENROLL_PREFIX}secret:{tok}", 600, secret)
    return {
        "username": username,
        "secret": secret,
        "otpauth_uri": otpauth_uri(secret=secret, username=username),
    }


@router.post("/totp/confirm-enrollment")
async def totp_enroll_confirm(body: TotpEnrollConfirmRequest, request: Request):
    """Confirm enrolment with a TOTP code; returns recovery codes once + a completion token.

    No session cookie is set here: the admin must acknowledge the codes (complete-enrollment)
    before signing in. A reload leaves them signed out but enrolled.
    """
    from ..audit_chain import write_audit_entry
    from ..totp_auth import generate_recovery_codes, hash_recovery_codes, verify_totp
    from ..totp_crypto import encrypt_totp_secret

    username = await _enrollment_username(body.enrollment_token, consume=True)
    if not username or database.redis_client is None:
        raise HTTPException(status_code=401, detail="Invalid or expired enrollment token")
    secret_key = f"{_ENROLL_PREFIX}secret:{body.enrollment_token.strip()}"
    secret = await database.redis_client.get(secret_key)
    if not secret:
        raise HTTPException(status_code=401, detail="Enrolment expired; sign in again")
    await database.redis_client.delete(secret_key)
    if not verify_totp(str(secret), body.totp_code.strip()):
        raise HTTPException(status_code=401, detail="Invalid one-time code")
    recovery = generate_recovery_codes()
    recovery_hashes = await hash_recovery_codes(recovery)
    await database.admin_users_collection.update_one(
        {"username": username},
        {
            "$set": {
                "totp_secret": encrypt_totp_secret(str(secret)),
                "totp_recovery_hashes": recovery_hashes,
                "totp_enrolled_at": time.time(),
            },
            "$unset": {"totp_enroll_by": ""},
            "$inc": {"auth_epoch": 1},
        },
    )
    from .. import api_tokens as api_tokens_mod
    from ..admin_session import revoke_user_sessions

    await api_tokens_mod.revoke_tokens_for_user(username)
    try:
        await revoke_user_sessions(username)
    except Exception:
        logger.warning("Session revocation after TOTP enrol failed for %s", username, exc_info=True)

    client_ip = await console_client_ip(request)
    try:
        await write_audit_entry(
            database.admin_audit_collection,
            database.admin_audit_meta_collection,
            {
                "user_id": username,
                "tenant_id": "global",
                "action": "admin_user_totp_enrolled",
                "details": {"username": username, "client_ip": client_ip},
            },
        )
    except Exception:
        logger.warning("TOTP enrol audit failed", exc_info=True)
    try:
        from ..notifications import inbox

        await inbox.upsert_firing(
            f"auth.totp_enrolled:{username}",
            source="console_auth",
            name="auth.totp_enrolled",
            severity="warning",
            summary=f"Second step enrolled for {username} from address {client_ip or 'unknown'}",
            labels={"username": username, "client_ip": client_ip or ""},
        )
    except Exception:
        logger.warning("TOTP enrol notification failed", exc_info=True)

    user = await _load_user(username)
    if not user:
        raise HTTPException(status_code=401, detail="User no longer exists")
    completion = secrets.token_urlsafe(24)
    await database.redis_client.setex(f"{_ENROLL_PREFIX}complete:{completion}", 600, username)
    return {
        "username": username,
        "recovery_codes": recovery,
        "completion_token": completion,
    }


@router.post("/totp/complete-enrollment")
async def totp_complete_enrollment(
    body: TotpCompleteEnrollmentRequest,
    request: Request,
    response: Response,
):
    """After the admin saved recovery codes: consume the completion token and issue a session."""
    if database.redis_client is None:
        raise HTTPException(status_code=503, detail="Session store temporarily unavailable")
    key = f"{_ENROLL_PREFIX}complete:{body.completion_token.strip()}"
    # Atomic consume: two concurrent completes cannot both mint a session.
    username = await database.redis_client.getdel(key)
    if not username:
        raise HTTPException(status_code=401, detail="Invalid or expired completion token")
    username = str(username)
    user = await _load_user(username)
    if not user or not (user.get("totp_secret") or "").strip():
        raise HTTPException(status_code=401, detail="User no longer exists")
    client_ip = await console_client_ip(request)
    return await _finish_totp_login(response, user=user, username=username, client_ip=client_ip)


@router.post("/totp/regenerate-recovery-codes")
async def totp_regenerate_recovery_codes(
    body: TotpRegenerateRecoveryRequest,
    request: Request,
):
    """Replace recovery codes for an enrolled admin; requires a current one-time code (never recovery)."""
    from ..admin_identity import get_admin_identity
    from ..api_tokens import require_interactive_session
    from ..audit_chain import write_audit_entry
    from ..totp_auth import generate_recovery_codes, hash_recovery_codes, verify_totp

    principal = await get_admin_identity(request)
    require_interactive_session(principal)
    username = principal.user_id
    client_ip = await console_client_ip(request)
    # Same throttle as the second step of sign-in (shared counters).
    await _throttle_before(client_ip=client_ip, username=username)
    user = await _load_user(username)
    if not user or not (user.get("totp_secret") or "").strip():
        raise HTTPException(status_code=400, detail="Second step is not enrolled")
    secret = await _plain_totp_secret(user, username)
    code = body.totp_code.strip()
    if await _totp_replay_store(username, code):
        await login_throttle.record_failure(client_ip=client_ip, username=username)
        raise HTTPException(status_code=401, detail="Invalid one-time code")
    if not verify_totp(secret, code):
        await login_throttle.record_failure(client_ip=client_ip, username=username)
        raise HTTPException(status_code=401, detail="Invalid one-time code")
    await login_throttle.record_success(client_ip=client_ip, username=username)
    recovery = generate_recovery_codes()
    recovery_hashes = await hash_recovery_codes(recovery)
    await database.admin_users_collection.update_one(
        {"username": username},
        {
            "$set": {
                "totp_recovery_hashes": recovery_hashes,
                "auth_changed_at": time.time(),
            },
            "$inc": {"auth_epoch": 1},
        },
    )
    # Keep this interactive session: sync epoch onto the current cookie session.
    from ..admin_session import revoke_user_sessions, rewrite_admin_session

    session_id = (request.cookies.get(config.ADMIN_SESSION_COOKIE_NAME) or "").strip()
    try:
        await revoke_user_sessions(username, except_session_id=session_id or None)
    except Exception:
        logger.warning("Session revocation after recovery regenerate failed for %s", username, exc_info=True)
    if session_id:
        fresh = await _load_user(username) or user
        epoch = int(fresh.get("auth_epoch") or 0)
        roles = [str(r) for r in (fresh.get("roles") or [])]
        tenant_id = str(fresh.get("tenant_id") or "global").strip() or "global"
        new_jwt = await run_blocking(
            issue_access_token,
            sub=username,
            tenant_id=tenant_id,
            roles=roles,
            second_step=True,
            auth_epoch=epoch,
        )
        await rewrite_admin_session(
            session_id,
            patch={"auth_epoch": epoch, "jwt_token": new_jwt, "roles": roles},
        )

    try:
        await write_audit_entry(
            database.admin_audit_collection,
            database.admin_audit_meta_collection,
            {
                "user_id": username,
                "tenant_id": "global",
                "action": "admin_user_totp_recovery_regenerated",
                "details": {"username": username, "client_ip": client_ip},
            },
        )
    except Exception:
        logger.warning("TOTP recovery regenerate audit failed", exc_info=True)
    return {"recovery_codes": recovery}


@router.post("/logout")
async def logout(request: Request, response: Response):
    """Clear BFF session cookie and delete server-side Redis lease."""
    session_id = (request.cookies.get(config.ADMIN_SESSION_COOKIE_NAME) or "").strip()
    if session_id:
        await delete_admin_session(session_id)
    if config.ADMIN_SESSION_COOKIE:
        response.delete_cookie(
            key=config.ADMIN_SESSION_COOKIE_NAME,
            path=config.ADMIN_SESSION_COOKIE_PATH,
        )
    return {"status": "logged_out"}


# --- W6F-LABA-SIGNIN (LABA-14) --------------------------------------------------------------------
# Kept at the end of the file so the line cites above stay valid.
CLOCK_NOT_SYNCHRONISED_HINT = (
    "This appliance's clock is not synchronised, so a correct code from your authenticator app can be "
    "refused. Ask whoever looks after the appliance to fix the time (Service status shows the clock), or use a "
    "recovery code."
)


async def _clock_hint_for_refused_code() -> dict[str, Any] | None:
    """``clock_synchronised: false`` plus a hint when Health's clock state says not synchronised.

    Same source as Health (host-agent node facts, ``metrics_api.collect_node_facts``). Reached only
    after a correct password, so a guesser learns nothing. Unknown or synchronised: nothing added.
    """
    from ..metrics_api import _read_host_node_facts

    try:
        facts = await asyncio.wait_for(_read_host_node_facts(), timeout=2.0)
    except Exception:  # noqa: BLE001 — no hint is the safe answer
        return None
    clock = facts.get("clock_sync") if isinstance(facts, dict) else None
    if isinstance(clock, dict) and clock.get("synchronised") is False:
        return {"clock_synchronised": False, "hint": CLOCK_NOT_SYNCHRONISED_HINT}
    return None
