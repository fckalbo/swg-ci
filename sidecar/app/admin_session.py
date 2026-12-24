"""Server-side admin BFF sessions (opaque cookie → Redis → JWT).

W2-E (F-034, F-086, F-081). Each session records whose it is (``user_id``), when that sign-in
happened (``created_at``), the account's ``auth_epoch`` at that time and how the operator signed
in (``method``: ``local`` or ``sso``). Every request re-reads a local account (30 s in-process
cache) and ends the session when the account is gone, disabled, lost a role or changed its
``auth_epoch``. ``ADMIN_SESSION_MAX_AGE_SECONDS`` caps every session however it was made.
``swg:admin_sessions_by_user:<user>`` lists a user's sessions so delete, demote, lock and
password reset end all of them at once, on every sidecar (Redis is shared).
SSO accounts live in the identity provider: the session keeps the IdP refresh token server-side
and re-checks it every ``ADMIN_SSO_RECHECK_SECONDS`` (5 min) on the next request (review P2-3).
"""

from __future__ import annotations

import asyncio
import json
import logging
import secrets
import time
from typing import Any

from fastapi import HTTPException, status
from prometheus_client import Counter
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from . import config, database, stale_read
from .auth import (
    Identity,
    OidcRefreshRefused,
    end_oidc_session,
    enforce_tenant_header_matches_identity,
    refresh_oidc_tokens,
    verify_admin_token_async,
    verify_oidc_access_token,
)
from .jwt_tokens import issue_access_token

logger = logging.getLogger(__name__)

SESSION_KEY_PREFIX = "swg:admin_session:"
USER_SESSIONS_KEY_PREFIX = "swg:admin_sessions_by_user:"
SESSION_METHODS = frozenset({"local", "sso"})
# Bounded staleness for changes that bypass revoke_user_sessions (HA: four sidecars).
SESSION_USER_CACHE_SECONDS = 30.0
_SESSION_USER_CACHE_MAX = 1024
_SESSION_USER_LOOKUP_TIMEOUT_SECONDS = 3.0
_session_user_cache: dict[str, tuple[float, dict[str, Any] | None]] = {}

swg_admin_session_created_total = Counter(
    "swg_admin_session_created_total",
    "Successful BFF admin session creations",
)
swg_admin_session_broker_logout_failures_total = Counter(
    "swg_admin_session_broker_logout_failures_total",
    "Brokered console sessions ended at the cap whose Keycloak logout failed (W9-4)",
)
swg_admin_session_auth_failures_total = Counter(
    "swg_admin_session_auth_failures_total",
    "Invalid, expired, or tampered admin session cookie validation failures",
    ["reason"],
)


def _now() -> float:
    """Wall clock for ``created_at`` and the absolute lifetime (tests replace it)."""
    return time.time()


def _monotonic() -> float:
    """Clock for the user cache (tests replace it)."""
    return time.monotonic()


def _uses_admin_session_cookie(path: str) -> bool:
    """Routes that should receive the BFF session cookie (Path=/admin in browser)."""
    return path.startswith("/admin") or path.startswith("/api/user")


def _session_redis_key(session_id: str) -> str:
    return f"{SESSION_KEY_PREFIX}{session_id}"


def _user_sessions_key(user_id: str) -> str:
    return f"{USER_SESSIONS_KEY_PREFIX}{user_id}"


def _record_session_auth_failure(reason: str) -> None:
    swg_admin_session_auth_failures_total.labels(reason=reason).inc()


def cookie_settings(*, session_id: str | None = None, max_age: int | None = None) -> dict[str, Any]:
    """Keyword args for ``Response.set_cookie`` / ``delete_cookie``."""
    ttl = max_age if max_age is not None else config.ADMIN_SESSION_TTL_SECONDS
    return {
        "key": config.ADMIN_SESSION_COOKIE_NAME,
        "value": session_id or "",
        "httponly": True,
        "secure": config.ADMIN_SESSION_COOKIE_SECURE,
        "samesite": "strict",
        "path": config.ADMIN_SESSION_COOKIE_PATH,
        "max_age": ttl,
    }


def session_ttl_seconds(created_at: float) -> int:
    """Idle TTL, cut so the session never outlives ``ADMIN_SESSION_MAX_AGE_SECONDS``."""
    remaining = config.ADMIN_SESSION_MAX_AGE_SECONDS - (_now() - float(created_at))
    return max(0, int(min(config.ADMIN_SESSION_TTL_SECONDS, remaining)))


def _account_view(doc: dict[str, Any] | None) -> dict[str, Any] | None:
    """What the per-request check needs; never the password hash or TOTP secret."""
    if not doc:
        return None
    return {
        "roles": [str(r) for r in (doc.get("roles") or [])],
        "disabled": bool(doc.get("disabled")),
        "auth_epoch": int(doc.get("auth_epoch") or 0),
        # Boolean only (F-154 / auth-check); never cache totp_secret.
        "second_step_enrolled": bool((doc.get("totp_secret") or "").strip()),
    }


def remember_session_user(user_id: str, doc: dict[str, Any] | None) -> None:
    """Prime the user cache with a record just read from Mongo (login)."""
    if len(_session_user_cache) >= _SESSION_USER_CACHE_MAX:
        _session_user_cache.clear()
    _session_user_cache[user_id] = (_monotonic(), _account_view(doc))


def forget_session_user(user_id: str) -> None:
    """Drop a cached user so the next request reads Mongo (account writes)."""
    _session_user_cache.pop(user_id, None)


async def _session_user(user_id: str) -> dict[str, Any] | None:
    """Account record for the per-request check, cached ``SESSION_USER_CACHE_SECONDS``.

    Raises:
        HTTPException: 503 when the account store cannot answer (fail closed, session kept).
    """
    hit = _session_user_cache.get(user_id)
    if hit is not None and _monotonic() - hit[0] < SESSION_USER_CACHE_SECONDS:
        return hit[1]
    coll = database.admin_users_collection
    if coll is None:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Admin account store unavailable")
    try:
        doc = await asyncio.wait_for(
            coll.find_one({"username": user_id}),
            timeout=_SESSION_USER_LOOKUP_TIMEOUT_SECONDS,
        )
    except Exception as exc:
        logger.warning("Admin session account lookup failed for %s", user_id, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Admin account store temporarily unavailable",
        ) from exc
    remember_session_user(user_id, doc)
    return _account_view(doc)


async def create_admin_session(
    *,
    jwt_token: str,
    username: str,
    tenant_id: str,
    roles: list[str],
    user_id: str | None = None,
    auth_epoch: int = 0,
    method: str = "local",
    created_at: float | None = None,
    sso_refresh_token: str | None = None,
    broker_alias: str | None = None,
) -> tuple[str, int]:
    """Persist the session server-side; return ``(session id, TTL)`` for the HttpOnly cookie.

    ``broker_alias`` (method ``sso``, W9-4): the session came through the company identity
    provider; it ends at ``ADMIN_SSO_BROKER_MAX_AGE_SECONDS`` after the sign-in (``broker_deadline``).

    ``user_id`` is the account key (local username, or the SSO subject); ``username`` is the
    display name. ``created_at`` is the sign-in time (a refresh keeps the original one).
    ``sso_refresh_token`` (method ``sso``) stays server-side for the 5-minute IdP re-check; an SSO
    session without one cannot be re-checked and lives ``ADMIN_SSO_RECHECK_SECONDS`` at most.

    Raises:
        RuntimeError: Redis unavailable.
        ValueError: unknown method, or the sign-in is older than the absolute lifetime.
    """
    if database.redis_client is None:
        raise RuntimeError("Redis unavailable for admin session store")
    if method not in SESSION_METHODS:
        raise ValueError(f"Unknown session method {method!r}")
    uid = user_id or username
    created = _now() if created_at is None else float(created_at)
    ttl = session_ttl_seconds(created)
    if method == "sso" and not sso_refresh_token:
        ttl = min(ttl, config.ADMIN_SSO_RECHECK_SECONDS)
    if broker_alias and method != "sso":
        raise ValueError("Only an SSO session can be brokered")
    broker_deadline = created + config.ADMIN_SSO_BROKER_MAX_AGE_SECONDS if broker_alias else None
    if broker_deadline is not None:
        # The key outlives the deadline a little, so the first request after it ends it with a logout.
        ttl = min(ttl, int(broker_deadline - _now()) + config.ADMIN_SSO_RECHECK_SECONDS)
    if ttl < 1:
        raise ValueError("Sign-in is older than ADMIN_SESSION_MAX_AGE_SECONDS")
    session_id = secrets.token_urlsafe(32)
    payload = {
        "jwt_token": jwt_token,
        "user_id": uid,
        "username": username,
        "tenant_id": tenant_id,
        "roles": roles,
        "created_at": created,
        "auth_epoch": int(auth_epoch),
        "method": method,
    }
    if method == "sso":
        payload["sso_checked_at"] = created
        if sso_refresh_token:
            payload["sso_refresh_token"] = sso_refresh_token
    if broker_deadline is not None:
        payload["broker_alias"] = str(broker_alias)
        payload["broker_deadline"] = broker_deadline
    key = _session_redis_key(session_id)
    await database.redis_client.setex(key, ttl, json.dumps(payload, separators=(",", ":")))
    try:
        index = _user_sessions_key(uid)
        await database.redis_client.sadd(index, session_id)
        await database.redis_client.expire(index, config.ADMIN_SESSION_MAX_AGE_SECONDS)
    except Exception:
        # A session missing from the index could not be ended at once: do not hand it out.
        await delete_admin_session(session_id)
        raise
    swg_admin_session_created_total.inc()
    return session_id, ttl


async def get_admin_session(session_id: str) -> dict[str, Any] | None:
    """Load session payload from Redis, or ``None`` when missing/expired."""
    payload, _reason = await _load_admin_session_payload(session_id)
    return payload


def _payload_is_current(data: Any) -> bool:
    """Sessions written before W2-E (no user, method or sign-in time) are refused."""
    return (
        isinstance(data, dict)
        and bool(data.get("jwt_token"))
        and bool(data.get("user_id"))
        and data.get("method") in SESSION_METHODS
        and isinstance(data.get("created_at"), (int, float))
    )


async def _load_admin_session_payload(session_id: str) -> tuple[dict[str, Any] | None, str | None]:
    """Return ``(payload, failure_reason)`` for session validation."""
    if not session_id or database.redis_client is None:
        return None, None
    try:
        raw = await database.redis_client.get(_session_redis_key(session_id))
    except Exception:
        logger.warning("Redis session lookup failed for %s", session_id[:8], exc_info=True)
        return None, "redis_unavailable"
    if not raw:
        return None, "expired_or_missing"
    try:
        data = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        await delete_admin_session(session_id)
        return None, "malformed"
    if not _payload_is_current(data):
        await delete_admin_session(session_id)
        return None, "malformed"
    return data, None


async def delete_admin_session(session_id: str, *, user_id: str | None = None) -> None:
    """Remove a session lease from Redis (and from its user's index when known)."""
    stale_read.forget(session_id)  # LABA-04: an ended session never reads during an outage
    if not session_id or database.redis_client is None:
        return
    try:
        await database.redis_client.delete(_session_redis_key(session_id))
        if user_id:
            await database.redis_client.srem(_user_sessions_key(user_id), session_id)
    except Exception:
        logger.warning("Failed to delete admin session %s", session_id[:8], exc_info=True)


async def revoke_user_sessions(user_id: str, *, except_session_id: str | None = None) -> int:
    """End every session of ``user_id`` now (delete, demote, lock, password reset).

    ``except_session_id`` keeps one session (must-acknowledge recovery after same-step enrol).

    Raises:
        RuntimeError: Redis unavailable; Redis errors propagate. Callers bump ``auth_epoch``
        first, so a session that survives a failed call still ends on its next check.
    """
    forget_session_user(user_id)
    stale_read.forget_user(user_id)
    client = database.redis_client
    if client is None:
        raise RuntimeError("Redis unavailable for admin session store")
    index = _user_sessions_key(user_id)
    members = [str(m) for m in (await client.smembers(index) or ())]
    keep = (except_session_id or "").strip()
    if keep:
        members = [m for m in members if m != keep]
    if members:
        await client.delete(*[_session_redis_key(m) for m in members])
        # SREM, not DEL: a session indexed meanwhile stays revocable (review P3-2).
        await client.srem(index, *members)
    return len(members)


# Same-step enable: the actor keeps one session for ten minutes to save recovery codes.
MUST_ACKNOWLEDGE_RECOVERY_SECONDS = 600


async def rewrite_admin_session(
    session_id: str,
    *,
    patch: dict[str, Any] | None = None,
    ttl_seconds: int | None = None,
) -> dict[str, Any] | None:
    """Merge ``patch`` into a live session payload and rewrite Redis. Returns the new payload."""
    sid = (session_id or "").strip()
    if not sid or database.redis_client is None:
        return None
    session, _reason = await _load_admin_session_payload(sid)
    if not session:
        return None
    if patch:
        session.update(patch)
    ttl = ttl_seconds
    if ttl is None:
        ttl = session_ttl_seconds(float(session["created_at"]))
    if ttl < 1:
        await delete_admin_session(sid, user_id=str(session.get("user_id") or ""))
        return None
    try:
        await database.redis_client.setex(
            _session_redis_key(sid),
            int(ttl),
            json.dumps(session, separators=(",", ":")),
        )
    except Exception:
        logger.warning("rewrite_admin_session failed for %s", sid[:8], exc_info=True)
        return None
    return session


async def mark_session_must_acknowledge(
    session_id: str,
    *,
    auth_epoch: int | None = None,
) -> bool:
    """Mark a session as recovery-ack-only and shorten its TTL to ten minutes.

    Returns False when the session is missing or Redis is down.
    """
    patch: dict[str, Any] = {"must_acknowledge_recovery": True}
    if auth_epoch is not None:
        patch["auth_epoch"] = int(auth_epoch)
    updated = await rewrite_admin_session(
        session_id,
        patch=patch,
        ttl_seconds=MUST_ACKNOWLEDGE_RECOVERY_SECONDS,
    )
    return updated is not None


def must_acknowledge_path_allowed(path: str) -> bool:
    """Paths a must-acknowledge session may still call."""
    p = (path or "").rstrip("/") or "/"
    return p in {
        "/admin/auth-check",
        "/admin/console-security/acknowledge-recovery",
        "/admin/console-security/pending-recovery",
        # Reissue requires the current interactive session + TOTP (same bar as enable).
        "/admin/console-security/reissue-recovery",
        "/admin/logout",
        "/api/auth/logout",
    }


async def _account_change_reason(session: dict[str, Any]) -> str | None:
    """Why a local session no longer matches its account, or ``None`` while it does.

    The 30 s cache may keep a session alive a little longer, never end one: an account write drops the
    cache only in the process that served it, so another worker can still hold a deleted account's
    record after the name was created again (W2-PF14). A refusal is therefore confirmed with a fresh read.
    """
    if session.get("method") != "local":
        return None
    user_id = str(session["user_id"])
    reason = _account_reason(session, await _session_user(user_id))
    if reason is None:
        return None
    forget_session_user(user_id)
    return _account_reason(session, await _session_user(user_id))


def _account_reason(session: dict[str, Any], account: dict[str, Any] | None) -> str | None:
    if account is None:
        return "user_missing"
    if account["disabled"]:
        return "user_disabled"
    if account["auth_epoch"] != int(session.get("auth_epoch") or 0):
        return "auth_epoch_changed"
    if not {str(r) for r in (session.get("roles") or [])} <= set(account["roles"]):
        return "roles_reduced"
    return None


_IDP_UNREACHABLE = "Identity provider unreachable: this SSO session cannot be re-checked; try again shortly"
_SSO_RECHECK_LOCK_SECONDS = 15
_SSO_RECHECK_GRACE_SECONDS = 30
_SSO_IDP_DOWN_RETRY_SECONDS = 30
_SSO_IDP_TIMEOUT_SECONDS = 8.0


async def _sso_recheck(session_id: str, session: dict[str, Any]) -> dict[str, Any] | None:
    """Re-check an SSO session with the IdP when ``ADMIN_SSO_RECHECK_SECONDS`` have passed.

    Refresh grant with the session's server-side refresh token. Refused (user disabled, IdP
    session ended), a token for another subject, or no console role left: ``None`` (the session
    ends). Roles changed: the session's roles follow (new server-side JWT). IdP unreachable:
    503, the session is kept, and the IdP is asked again after 30 s at the earliest.

    Raises:
        HTTPException: 503 (fail closed) while the IdP cannot be asked.
    """
    now = _now()
    checked = float(session.get("sso_checked_at") or session["created_at"])
    if now - checked < config.ADMIN_SSO_RECHECK_SECONDS:
        return session
    refresh = session.get("sso_refresh_token")
    if not refresh:
        return None
    client = database.redis_client
    down_key = f"swg:admin_session_sso_down:{session_id}"
    lock_key = f"swg:admin_session_sso_lock:{session_id}"
    if float(await client.get(down_key) or 0) > now:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=_IDP_UNREACHABLE)
    if not await client.set(lock_key, "1", ex=_SSO_RECHECK_LOCK_SECONDS, nx=True):
        # Another request of this session is re-checking it right now.
        if now - checked < config.ADMIN_SSO_RECHECK_SECONDS + _SSO_RECHECK_GRACE_SECONDS:
            return session
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=_IDP_UNREACHABLE)
    try:
        try:
            tokens = await asyncio.wait_for(
                asyncio.to_thread(refresh_oidc_tokens, str(refresh)), timeout=_SSO_IDP_TIMEOUT_SECONDS
            )
            claims = await asyncio.wait_for(
                asyncio.to_thread(verify_oidc_access_token, str(tokens["access_token"])),
                timeout=_SSO_IDP_TIMEOUT_SECONDS,
            )
        except OidcRefreshRefused:
            logger.info("SSO session %s refused by the IdP", session_id[:8])
            return None
        except (OSError, asyncio.TimeoutError) as exc:  # URLError is an OSError
            logger.warning("SSO re-check: IdP unreachable for session %s", session_id[:8], exc_info=True)
            await client.set(down_key, str(now + _SSO_IDP_DOWN_RETRY_SECONDS), ex=_SSO_IDP_DOWN_RETRY_SECONDS)
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=_IDP_UNREACHABLE) from exc
        except Exception:
            logger.warning("SSO re-check: IdP answer refused for session %s", session_id[:8], exc_info=True)
            return None
        if str(claims.get("sub")) != str(session["user_id"]):
            return None
        if session.get("broker_alias") and claims.get("identity_provider") != session["broker_alias"]:
            return None
        from .identity.console_role_map import effective_console_roles

        roles = await effective_console_roles(claims)
        if not roles:
            return None
        if set(roles) != {str(r) for r in (session.get("roles") or [])}:
            session["roles"] = roles
            session["jwt_token"] = await asyncio.to_thread(
                issue_access_token,
                sub=str(session["user_id"]),
                tenant_id=(session.get("tenant_id") or "global"),
                roles=roles,
                auth_epoch=int(session.get("auth_epoch") or 0),
            )
        session["sso_refresh_token"] = tokens.get("refresh_token") or refresh
        session["sso_checked_at"] = now
        # Same expiry as before: SSO sessions start at the exchange, so the TTL is not extended.
        left = int(min(config.ADMIN_SESSION_TTL_SECONDS, config.ADMIN_SESSION_MAX_AGE_SECONDS) - (now - float(session["created_at"])))
        if session.get("broker_deadline") is not None:
            left = min(left, int(float(session["broker_deadline"]) - now) + config.ADMIN_SSO_RECHECK_SECONDS)
        if left < 1:
            return None
        written = await client.set(
            _session_redis_key(session_id), json.dumps(session, separators=(",", ":")), ex=left, xx=True
        )
        return session if written else None  # revoked meanwhile
    finally:
        await client.delete(lock_key)


def _broker_cap_reached(session: dict[str, Any]) -> bool:
    """A brokered session at or past its deadline (an unreadable deadline counts as reached)."""
    if "broker_deadline" not in session:
        return False
    try:
        return _now() >= float(session["broker_deadline"])
    except (TypeError, ValueError):
        return True


async def _end_brokered_session(session_id: str, user_id: str, session: dict[str, Any]) -> None:
    """W9-4 cap (design §6): delete the console session first, then try to end our Keycloak SSO
    session. A slow or failing logout never keeps the console session; it is logged and counted,
    and the exchange's ``auth_time`` check refuses tokens minted from the surviving SSO session."""
    await delete_admin_session(session_id, user_id=user_id)
    _record_session_auth_failure("broker_cap")
    refresh = session.get("sso_refresh_token")
    if not refresh:
        return
    try:
        await asyncio.wait_for(asyncio.to_thread(end_oidc_session, str(refresh)), timeout=_SSO_IDP_TIMEOUT_SECONDS)
    except Exception as exc:  # noqa: BLE001 — the session is already gone; record and go on
        swg_admin_session_broker_logout_failures_total.inc()
        logger.warning("brokered session %s: Keycloak logout failed (%s)", session_id[:8], type(exc).__name__)


async def resolve_identity_from_session_cookie(request: Request) -> Identity | None:
    """Validate ``swg_admin_session`` cookie and return hydrated ``Identity``.

    Raises:
        HTTPException: 503 when the account store is down; 403 on a tenant header mismatch.
    """
    if not config.ADMIN_SESSION_COOKIE:
        return None
    session_id = (request.cookies.get(config.ADMIN_SESSION_COOKIE_NAME) or "").strip()
    if not session_id:
        return None
    session, failure_reason = await _load_admin_session_payload(session_id)
    if not session:
        if failure_reason:
            _record_session_auth_failure(failure_reason)
        if failure_reason == "redis_unavailable":
            # LABA-03: get_admin_identity may answer an allowed read from this session's lease.
            request.state.session_store_outage = "redis"
        elif failure_reason == "expired_or_missing":
            stale_read.forget(session_id)
        return None
    user_id = str(session["user_id"])
    if _now() - float(session["created_at"]) > config.ADMIN_SESSION_MAX_AGE_SECONDS:
        await delete_admin_session(session_id, user_id=user_id)
        _record_session_auth_failure("max_age")
        return None
    if _broker_cap_reached(session):
        await _end_brokered_session(session_id, user_id, session)
        return None
    if session["method"] == "sso":
        try:
            rechecked = await _sso_recheck(session_id, session)
        except HTTPException:
            raise
        except Exception as exc:
            logger.warning("SSO re-check failed for session %s", session_id[:8], exc_info=True)
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=_IDP_UNREACHABLE) from exc
        if rechecked is None:
            await delete_admin_session(session_id, user_id=user_id)
            _record_session_auth_failure("sso_recheck")
            return None
        session = rechecked
    session_tenant = (session.get("tenant_id") or "global").strip() or "global"
    try:
        identity = await verify_admin_token_async(
            str(session["jwt_token"]),
            default_tenant=session_tenant,
        )
    except Exception:
        await delete_admin_session(session_id, user_id=user_id)
        _record_session_auth_failure("invalid_jwt")
        return None
    try:
        changed = await _account_change_reason(session)
    except HTTPException as exc:
        if exc.status_code == status.HTTP_503_SERVICE_UNAVAILABLE:
            request.state.session_store_outage = "mongo"  # LABA-04, as above
        raise
    if changed:
        await delete_admin_session(session_id, user_id=user_id)
        _record_session_auth_failure(changed)
        return None
    if not (identity.tenant_id or "").strip():
        identity.tenant_id = session_tenant
    identity.claims["session_method"] = session["method"]
    identity.claims["display_name"] = str(session.get("username") or user_id)
    identity.claims["must_acknowledge_recovery"] = bool(session.get("must_acknowledge_recovery"))
    enforce_tenant_header_matches_identity(request, identity)
    try:
        await stale_read.remember(session_id, identity, session)
    except Exception:  # noqa: BLE001 — never fails a checked session
        logger.warning("stale-read lease not kept", exc_info=True)
    return identity


class AdminSessionMiddleware(BaseHTTPMiddleware):
    """Hydrate ``request.state.admin_identity`` for ``/admin/*`` when session cookie is valid."""

    async def dispatch(self, request: Request, call_next) -> Response:
        if config.ADMIN_SESSION_COOKIE and _uses_admin_session_cookie(request.url.path):
            try:
                identity = await resolve_identity_from_session_cookie(request)
            except HTTPException:
                # Raised here it would be a 500; the route dependency resolves again and answers.
                identity = None
            if identity is not None:
                request.state.admin_identity = identity
        return await call_next(request)
