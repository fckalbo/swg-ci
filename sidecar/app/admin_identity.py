"""Admin API principal resolution: Bearer JWT (RS256) or optional legacy HTTP Basic."""

import asyncio
import base64
import binascii
import logging
from datetime import datetime, timezone

import secrets
from fastapi import HTTPException, Request, status

from . import config, database
from .blocking_crypto import check_password
from .auth import (
    CONSOLE_ROLES,
    Identity,
    enforce_tenant_header_matches_identity,
    verify_admin_token_async,
)

logger = logging.getLogger(__name__)


async def log_admin_auth_attempt(username: str, success: bool, source: str, detail: str = ""):
    """Best-effort insert into ``admin_auth_log`` (failures are swallowed)."""
    try:
        await database.mongo_collection.database["admin_auth_log"].insert_one(
            {
                "timestamp": datetime.now(timezone.utc),
                "username": username,
                "success": success,
                "source": source,
                "detail": detail,
            }
        )
    except Exception as exc:
        logger.warning("admin_auth_log insert failed: %s", exc, exc_info=True)


# Same object as auth.CONSOLE_ROLES — do not fork this set (W4-R R2 P1).
_CONSOLE_ROLES = CONSOLE_ROLES
_TOTP_ROLES = frozenset({"admin", "superadmin"})


async def _refuse_stale_or_unsigned_second_step_console_jwt(identity: Identity) -> None:
    """End console-account bearer JWTs after account / second-step changes (W2-F R2 P1).

    Non-console identities (classify ``envoy-wasm``, pilot devices, appeal tokens) never
    reach this helper: they use other audiences and verifiers. Here we only see
    ``aud=swg-admin-api`` principals.

    A JWT carries a completed second step as claim ``second_step: true``, set only by
    ``issue_access_token(..., second_step=True)`` after a sign-in that passed it (or when
    two-step was not required). Lab JWTs without that claim are refused when the account
    needs a second step.

    Binding to the account: JWTs that carry ``auth_epoch`` (minted with the account's
    counter at issue time) are refused when that counter differs — exact match, so a
    change in the same second as ``iat`` still ends the token. JWTs minted before that
    claim existed keep the ``iat < auth_changed_at`` rule: they stay valid until the
    account next changes, then are refused (upgrade behaviour).
    """
    roles = {str(r).strip() for r in (identity.roles or [])}
    if not (roles & _CONSOLE_ROLES):
        return
    coll = database.admin_users_collection
    if coll is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="the account store is not available",
        )
    try:
        user = await coll.find_one({"username": identity.user_id})
    except Exception as exc:
        logger.warning("Console JWT account lookup failed", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="the account store is not available",
        ) from exc
    # A real account record is a mapping (Motor dict / FakeUsers copy). Anything else
    # (sync MagicMock stub, wrong-shaped answer) means the store is not usable — refuse.
    if user is not None and not isinstance(user, dict):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="the account store is not available",
        )
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account no longer exists",
        )
    if user.get("disabled"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is locked",
        )
    claims = identity.claims or {}
    if "auth_epoch" in claims:
        if int(claims.get("auth_epoch") or 0) != int(user.get("auth_epoch") or 0):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Account changed since this token was issued; sign in again",
            )
    else:
        # Pre-upgrade / lab JWT without epoch: whole-second iat vs auth_changed_at.
        iat = float(claims.get("iat") or 0)
        if iat < float(user.get("auth_changed_at") or 0):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Account changed since this token was issued; sign in again",
            )
    from .console_security import two_step_signin_enabled

    account_roles = {str(r).strip() for r in (user.get("roles") or [])}
    if await two_step_signin_enabled() and (account_roles & _TOTP_ROLES):
        if not claims.get("second_step"):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Two-step sign-in required; sign in with password and one-time code",
            )


def _parse_basic_credentials(request: Request) -> tuple[str, str] | None:
    """Decode HTTP Basic credentials from ``Authorization``, or return ``None``."""
    header = request.headers.get("Authorization")
    if not header or not header.lower().startswith("basic "):
        return None
    try:
        raw = base64.b64decode(header[6:].strip(), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None
    if ":" not in raw:
        return None
    username, _, password = raw.partition(":")
    return username, password


async def get_admin_identity(request: Request) -> Identity:
    """Resolve BFF session cookie, Bearer JWT, or optional legacy HTTP Basic.

    LABA-04 / LABA-03: during an account-store or session-store outage, an already-checked console
    session may still GET the session probe, Health and the bell, read-only (``stale_read``).
    """
    from . import stale_read

    try:
        identity = None
        if not request.headers.get("Authorization"):
            # The session middleware already met the outage on this request: do not wait for it twice.
            identity = stale_read.read_only_identity(request)
        if identity is None:
            identity = await _resolve_admin_identity(request)
    except HTTPException:
        identity = stale_read.read_only_identity(request)
        if identity is None:
            raise
    except Exception as exc:
        logger.warning(
            "Admin identity resolution failed path=%s: %s",
            request.url.path,
            exc,
            exc_info=True,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Admin authentication backend temporarily unavailable",
        ) from exc
    # Must-acknowledge sessions (same-step enable) may only finish saving recovery codes.
    # Checked here so middleware-cached identities cannot bypass the gate.
    claims = identity.claims or {}
    if claims.get("must_acknowledge_recovery"):
        from .admin_session import must_acknowledge_path_allowed

        if not must_acknowledge_path_allowed(request.url.path or ""):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="finish saving your recovery codes",
            )
    return identity


async def _resolve_admin_identity(request: Request) -> Identity:
    """Inner resolver — callers should use ``get_admin_identity``."""
    cached = getattr(request.state, "admin_identity", None)
    if isinstance(cached, Identity):
        return cached

    if config.ADMIN_SESSION_COOKIE:
        from .admin_session import resolve_identity_from_session_cookie

        session_identity = await resolve_identity_from_session_cookie(request)
        if session_identity is not None:
            enforce_tenant_header_matches_identity(request, session_identity)
            request.state.admin_identity = session_identity
            return session_identity

    auth = request.headers.get("Authorization") or ""
    if auth.lower().startswith("bearer ") and auth[7:].strip():
        token = auth[7:].strip()
        from .api_tokens import is_api_token_string, resolve_api_token

        if is_api_token_string(token):
            from .api_tokens import route_requires_interactive_session

            path = request.url.path or ""
            if path.startswith("/classify") or path.startswith("/pilot"):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="API tokens cannot access this path",
                )
            if route_requires_interactive_session(request.method, path):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="This action requires an interactive console session",
                )
            identity = await resolve_api_token(request, token)
            if identity is None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid or expired API token",
                )
            enforce_tenant_header_matches_identity(request, identity)
            request.state.admin_identity = identity
            return identity
        try:
            identity = await asyncio.wait_for(
                verify_admin_token_async(token, default_tenant="global"),
                timeout=8.0,
            )
        except asyncio.TimeoutError as exc:
            logger.warning("Admin Bearer JWT verification timed out path=%s", request.url.path)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Admin token verification timed out",
            ) from exc
        except Exception as exc:
            logger.debug("Admin Bearer JWT rejected path=%s", request.url.path, exc_info=True)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid admin Bearer token",
            ) from exc
        await _refuse_stale_or_unsigned_second_step_console_jwt(identity)
        enforce_tenant_header_matches_identity(request, identity)
        request.state.admin_identity = identity
        return identity

    if config.ADMIN_ALLOW_BASIC_AUTH:
        parsed = _parse_basic_credentials(request)
        if parsed:
            username, password = parsed
            username_ok = secrets.compare_digest(username, config.ADMIN_USERNAME)
            password_ok = False
            if username_ok:
                password_ok = await check_password(password, config.ADMIN_PASSWORD_HASH)

            if not (username_ok and password_ok):
                await log_admin_auth_attempt(
                    username=username,
                    success=False,
                    source="sidecar_admin_api_basic",
                    detail=f"path={request.url.path}",
                )
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid admin credentials",
                    headers={"WWW-Authenticate": 'Basic realm="SWG Admin"'},
                )

            await log_admin_auth_attempt(
                username=username,
                success=True,
                source="sidecar_admin_api_basic",
                detail=f"path={request.url.path}",
            )
            identity = Identity(
                tenant_id="global",
                user_id=username,
                claims={},
                roles=list(config.ADMIN_BASIC_AUTH_ROLES),
            )
            enforce_tenant_header_matches_identity(request, identity)
            request.state.admin_identity = identity
            return identity

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Admin authentication requires Bearer JWT or valid Basic credentials",
        headers={"WWW-Authenticate": 'Bearer realm="SWG Admin"'},
    )

