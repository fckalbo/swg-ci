"""Authentication: local JWT, OIDC JWKS, tenant context, and FastAPI identity dependencies."""
import asyncio
import logging
import json
import threading
import time
from contextvars import ContextVar
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable
from urllib import request as urlrequest
from urllib.error import HTTPError
from urllib.parse import urlencode

from fastapi import Depends, HTTPException, Request, status

_TENANT_HEADER_NAMES = ("X-SWG-Tenant-Id", "X-Tenant-Id")
import jwt
from jwt.algorithms import RSAAlgorithm

from . import config
from .classify_service_token import is_placeholder_classify_jwt
from .jwt_support import decode_local_service_jwt

# DEV_MODE must be false in production.
# Production: RS256 verification and strict missing-token handling are required;
# the dev fallback must never run in production.
logger = logging.getLogger(__name__)

_JWT_DECODE_OPTIONS: dict[str, Any] = {"verify_exp": True, "verify_signature": True}

current_tenant_id: ContextVar[str] = ContextVar("current_tenant_id", default="global")
current_user_id: ContextVar[str] = ContextVar("current_user_id", default="anonymous")
_oidc_jwks_cache: dict[str, Any] = {"keys": None, "fetched_at": 0.0}
_OIDC_JWKS_TTL_SECONDS = 300
# F-042: at most one IdP key fetch per 60 s per process, whatever tokens arrive.
_OIDC_JWKS_MIN_FETCH_INTERVAL_SECONDS = 60
_oidc_jwks_lock = threading.Lock()


@dataclass
class Identity:
    """Authenticated principal derived from JWT/OIDC claims."""

    tenant_id: str
    user_id: str
    claims: dict[str, Any]
    roles: list[str] = field(default_factory=list)


# ---------- Tenant context & Redis key helpers ----------
def normalize_roles_from_claims(raw: Any | None) -> list[str]:
    """Normalize JWT `roles` claim to a non-empty-ish list of strings."""
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = raw.strip()
        return [raw] if raw else []
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if str(x).strip()]
    return []


def get_tenant_id() -> str:
    """Return the tenant id from the current request context variable."""
    return current_tenant_id.get()


def get_user_id() -> str:
    """Return the user id from the current request context variable."""
    return current_user_id.get()


def set_identity_context(tenant_id: str, user_id: str):
    """Bind tenant and user ids to ContextVars for downstream Redis key helpers.

    Side effects:
        Updates ``current_tenant_id`` and ``current_user_id``.
    """
    current_tenant_id.set((tenant_id or "global").strip() or "global")
    current_user_id.set((user_id or "anonymous").strip() or "anonymous")


def tenant_id_from_request_headers(request: Request) -> str | None:
    """Return normalized tenant id from spoofable headers, or ``None`` if absent."""
    for name in _TENANT_HEADER_NAMES:
        raw = request.headers.get(name)
        if raw is not None and str(raw).strip():
            return str(raw).strip()
    return None


def enforce_tenant_header_matches_identity(request: Request, identity: Identity) -> None:
    """Reject requests whose tenant header disagrees with the JWT ``tenant_id`` claim."""
    header_tid = tenant_id_from_request_headers(request)
    if header_tid is None:
        return
    jwt_tid = (identity.tenant_id or "global").strip() or "global"
    if header_tid != jwt_tid:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tenant header does not match authenticated tenant",
        )


def get_tenant_key(*parts: str, tenant_id: str | None = None) -> str:
    """Build a Redis key ``tenant:{id}:{suffix}`` from optional colon-separated parts.

    Args:
        *parts: Key segments after the tenant prefix (colons stripped from ends).
        tenant_id: Override tenant; defaults to ``get_tenant_id()``.

    Returns:
        Namespaced Redis key string.
    """
    resolved_tenant = tenant_id or get_tenant_id()
    filtered = [part.strip(":") for part in parts if part]
    suffix = ":".join(filtered)
    if suffix:
        return f"tenant:{resolved_tenant}:{suffix}"
    return f"tenant:{resolved_tenant}"


# ---------- Local JWT (RS256 service tokens) ----------
def _resolved_jwt_public_key_path() -> Path:
    """Resolve ``JWT_PUBLIC_KEY_PATH`` relative to the repo root when not absolute."""
    key_path = Path(config.JWT_PUBLIC_KEY_PATH)
    if not key_path.is_absolute():
        key_path = Path(__file__).resolve().parents[2] / key_path
    return key_path


@lru_cache(maxsize=32)
def _read_jwt_public_pem(resolved_path: str) -> str:
    """Read PEM public key text from disk (LRU-cached by resolved path).

    Raises:
        RuntimeError: When the key file does not exist.
    """
    key_path = Path(resolved_path)
    if not key_path.exists():
        raise RuntimeError(f"JWT public key not found at {key_path}")
    return key_path.read_text()


def _load_jwt_public_key() -> str:
    """Return PEM for local RS256/ES256 service JWT verification."""
    return _read_jwt_public_pem(str(_resolved_jwt_public_key_path().resolve()))


def _decode_local_service_token(token: str, *, expected_audience: str | None = None) -> dict[str, Any]:
    """Verify and decode a local service JWT using the configured public key."""
    audience: str | None = None
    if config.JWT_REQUIRE_AUDIENCE or expected_audience:
        audience = expected_audience
        if not audience:
            raise ValueError("expected_audience is required when JWT audience verification is enabled")
    issuer = config.JWT_ISSUER or None
    claims = decode_local_service_jwt(
        token,
        public_key_pem=_load_jwt_public_key(),
        options=dict(_JWT_DECODE_OPTIONS),
        audience=audience,
        issuer=issuer,
    )
    if expected_audience and not _claim_audience_matches(claims, expected_audience):
        raise ValueError(
            f"Local JWT audience mismatch: expected {expected_audience!r}, got {claims.get('aud')!r}"
        )
    return claims


# ---------- OIDC JWKS verification ----------
def _is_oidc_enabled() -> bool:
    """True when SSO is on and both OIDC issuer and JWKS URLs are configured."""
    if not getattr(config, "SWG_SSO_ENABLED", False):
        return False
    return bool(config.OIDC_ISSUER_URL and config.OIDC_JWKS_URL)


def _fetch_oidc_jwks() -> dict[str, Any]:
    """Fetch OIDC JWKS JSON with a 5-minute in-process cache.

    Side effects:
        Updates ``_oidc_jwks_cache``; performs HTTP GET to ``OIDC_JWKS_URL``.

    Raises:
        Propagates urllib/network errors to the caller.
    """
    return _oidc_jwks(force=False)


def _oidc_jwks(*, force: bool) -> dict[str, Any]:
    """IdP keys: cached 5 minutes; each kind of fetch at most once per 60 s.

    The cache refresh is retried at most once per 60 s after a failure (IdP down). ``force``
    (an unknown ``kid``, key rotation) refetches fresh keys at most once per 60 s; inside that
    window the cached keys are returned and the unknown ``kid`` is refused without a fetch.
    Stale keys are never used: with none fresh and the window closed this raises.
    """
    with _oidc_jwks_lock:  # one fetch at a time; waiting threads then see the new keys
        now = time.time()
        keys = _oidc_jwks_cache.get("keys")
        fetched_at = float(_oidc_jwks_cache.get("fetched_at") or 0.0)
        fresh = bool(keys) and (now - fetched_at) < _OIDC_JWKS_TTL_SECONDS
        if fresh and not force:
            return keys
        gate = "forced_at" if force else "attempted_at"
        last = float(_oidc_jwks_cache.get(gate) or 0.0)
        if now - last < _OIDC_JWKS_MIN_FETCH_INTERVAL_SECONDS:
            if fresh:
                return keys
            raise ValueError("OIDC JWKS unavailable (next fetch allowed within 60 s)")
        _oidc_jwks_cache[gate] = now
        req = urlrequest.Request(config.OIDC_JWKS_URL, headers={"Accept": "application/json"})
        with urlrequest.urlopen(req, timeout=5.0) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        _oidc_jwks_cache["keys"] = payload
        _oidc_jwks_cache["fetched_at"] = now
        return payload


def _jwks_has_kid(jwks: dict[str, Any], kid: str) -> bool:
    return any(jwk.get("kid") == kid and jwk.get("kty") == "RSA" for jwk in jwks.get("keys", []))


def _decode_with_jwks(token: str, jwks: dict[str, Any]) -> dict[str, Any]:
    """Decode an RS256 OIDC access token using a matching JWK from ``jwks``.

    Raises:
        ValueError: Unsupported alg, or no matching JWK for the token ``kid``.
    """
    headers = jwt.get_unverified_header(token)
    kid = headers.get("kid")
    alg = headers.get("alg")
    if alg != "RS256":
        raise ValueError(f"Unsupported OIDC token alg: {alg!r}")
    for jwk in jwks.get("keys", []):
        if kid and jwk.get("kid") != kid:
            continue
        if jwk.get("kty") != "RSA":
            continue
        key = RSAAlgorithm.from_jwk(json.dumps(jwk))
        return jwt.decode(
            token,
            key=key,
            algorithms=["RS256"],
            audience=config.OIDC_CLIENT_ID,
            issuer=config.OIDC_ISSUER_URL,
            options=_JWT_DECODE_OPTIONS,
        )
    raise ValueError("No matching JWK found for token kid")


def verify_oidc_token(token: str) -> dict[str, Any]:
    """Verify OIDC JWT via JWKS (issuer, audience ``OIDC_CLIENT_ID``, expiry).

    F-042: a bad token never makes the sidecar fetch the IdP keys. A token whose ``kid`` is in
    the cached set is checked against it, whatever its signature. Only an unknown ``kid`` (key
    rotation) forces a refresh, at most once per 60 s; inside that window it is refused.

    Returns:
        Decoded JWT claims dict.

    Raises:
        RuntimeError: OIDC is not configured.
        ValueError, jwt.PyJWTError: Verification failed.
    """
    if not _is_oidc_enabled():
        raise RuntimeError("OIDC not configured")
    headers = jwt.get_unverified_header(token)  # not a JWT: refused before any fetch
    if headers.get("alg") != "RS256":
        raise ValueError(f"Unsupported OIDC token alg: {headers.get('alg')!r}")
    jwks = _fetch_oidc_jwks()
    kid = headers.get("kid")
    if kid and not _jwks_has_kid(jwks, kid):
        jwks = _oidc_jwks(force=True)
    return _decode_with_jwks(token, jwks)


def _extract_identity_from_claims(claims: dict[str, Any], *, default_tenant: str = "global") -> Identity:
    """Map JWT claims (including Keycloak ``realm_access.roles``) to ``Identity``."""
    user_id = str(claims.get("sub") or "anonymous")
    claim_tid = claims.get("tenant_id")
    if claim_tid is not None and str(claim_tid).strip():
        tenant_id = str(claim_tid).strip()
    else:
        tenant_id = (default_tenant or "global").strip() or "global"
    roles = normalize_roles_from_claims(claims.get("roles"))
    if not roles:
        realm_access = claims.get("realm_access")
        if isinstance(realm_access, dict):
            roles = normalize_roles_from_claims(realm_access.get("roles"))
    return Identity(
        tenant_id=tenant_id,
        user_id=user_id,
        claims=dict(claims),
        roles=roles,
    )


# ---------- SSO console sessions (W2-E F-081, review P2-3) ----------
# Single source for console role membership: admin._ALLOWED_ADMIN_ROLES and
# admin_identity._CONSOLE_ROLES (Bearer disable / epoch / lock checks) alias this set.
# IdP roles outside it give no console access.
CONSOLE_ROLES = frozenset(
    {"admin", "auditor", "policy_editor", "superadmin", "soc_analyst", "helpdesk"}
)


class OidcRefreshRefused(Exception):
    """The IdP refused the refresh token (user disabled or deleted, IdP session ended)."""


def verify_oidc_access_token(token: str) -> dict[str, Any]:
    """``verify_oidc_token`` plus: an access token (``typ`` absent or Bearer, not an ID token),
    issued to the Admin UI client (``azp`` absent or ``OIDC_CLIENT_ID``), with a subject.

    Raises:
        ValueError, jwt.PyJWTError, RuntimeError: refused.
    """
    claims = verify_oidc_token(token)
    typ = claims.get("typ")
    if typ is not None and str(typ).lower() != "bearer":
        raise ValueError(f"not an access token (typ={typ!r})")
    azp = claims.get("azp")
    if azp is not None and azp != config.OIDC_CLIENT_ID:
        raise ValueError("token issued to another client")
    if not str(claims.get("sub") or "").strip():
        raise ValueError("token has no subject")
    return claims


def console_roles_from_claims(claims: dict[str, Any]) -> list[str]:
    """IdP roles (``roles`` or Keycloak ``realm_access.roles``) that are console roles."""
    return [r for r in _extract_identity_from_claims(claims).roles if r in CONSOLE_ROLES]


def refresh_oidc_tokens(refresh_token: str) -> dict[str, Any]:
    """Refresh grant at ``OIDC_TOKEN_URL`` for the public Admin UI client (blocking, 5 s timeout).

    Returns:
        The token response (``access_token``, usually a rotated ``refresh_token``).

    Raises:
        OidcRefreshRefused: the IdP answered 4xx (``invalid_grant``: disabled user, ended session).
        URLError, OSError, ValueError: the IdP could not be asked (outage) or answered nonsense.
    """
    if not _is_oidc_enabled() or not config.OIDC_TOKEN_URL:
        raise RuntimeError("OIDC not configured")
    body = urlencode(
        {"grant_type": "refresh_token", "refresh_token": refresh_token, "client_id": config.OIDC_CLIENT_ID}
    ).encode()
    req = urlrequest.Request(
        config.OIDC_TOKEN_URL,
        data=body,
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
    )
    try:
        with urlrequest.urlopen(req, timeout=5.0) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except HTTPError as exc:
        if 400 <= exc.code < 500:
            raise OidcRefreshRefused(f"IdP refused the refresh (HTTP {exc.code})") from exc
        raise
    if not isinstance(payload, dict) or not payload.get("access_token"):
        raise ValueError("IdP token response has no access_token")
    return payload


def end_oidc_session(refresh_token: str) -> None:
    """End our Keycloak SSO session (W9-4 brokered cap): POST ``client_id`` + refresh token to the
    logout endpoint next to ``OIDC_TOKEN_URL`` (blocking, 5 s timeout).

    Raises:
        HTTPError, URLError, OSError, RuntimeError: the logout did not happen (the caller has
        already ended the console session and only logs this).
    """
    if not _is_oidc_enabled() or not config.OIDC_TOKEN_URL.endswith("/token"):
        raise RuntimeError("OIDC not configured")
    url = config.OIDC_TOKEN_URL[: -len("/token")] + "/logout"
    body = urlencode({"client_id": config.OIDC_CLIENT_ID, "refresh_token": refresh_token}).encode()
    req = urlrequest.Request(
        url, data=body, method="POST", headers={"Content-Type": "application/x-www-form-urlencoded"}
    )
    with urlrequest.urlopen(req, timeout=5.0) as resp:
        resp.read(4096)


def _claim_audience_matches(claims: dict[str, Any], expected_audience: str) -> bool:
    """Return True when ``expected_audience`` appears in the JWT ``aud`` claim."""
    aud = claims.get("aud")
    if aud is None:
        return False
    if isinstance(aud, str):
        return aud == expected_audience
    if isinstance(aud, (list, tuple, set)):
        return expected_audience in aud
    return False


def verify_token_with_fallback(
    token: str,
    *,
    default_tenant: str = "global",
    expected_audience: str | None = None,
) -> Identity:
    """Try OIDC JWKS verification, then local RS256/ES256 service JWT.

    Raises:
        ValueError: When both OIDC and local verification fail.
    """
    last_exc: Exception | None = None
    # Prefer local service JWT before OIDC JWKS fetch — avoids multi-second DNS/timeouts on lab tokens.
    try:
        claims = _decode_local_service_token(token, expected_audience=expected_audience)
        return _extract_identity_from_claims(claims, default_tenant=default_tenant)
    except Exception as exc:
        last_exc = exc
    if _is_oidc_enabled():
        try:
            claims = verify_oidc_token(token)
            if expected_audience and not _claim_audience_matches(claims, expected_audience):
                raise ValueError("Invalid token audience alignment")
            return _extract_identity_from_claims(claims, default_tenant=default_tenant)
        except Exception as exc:
            if last_exc:
                raise ValueError(f"Local JWT and OIDC validation failed: {last_exc}; {exc}") from exc
            raise
    if last_exc:
        raise last_exc
    raise ValueError("No authentication method configured")


async def verify_token_with_fallback_async(
    token: str,
    *,
    default_tenant: str = "global",
    expected_audience: str | None = None,
) -> Identity:
    """Non-blocking wrapper for JWT/OIDC verification (may perform network I/O)."""
    return await asyncio.to_thread(
        verify_token_with_fallback,
        token,
        default_tenant=default_tenant,
        expected_audience=expected_audience,
    )


async def verify_admin_token_async(token: str, *, default_tenant: str = "global") -> Identity:
    """Verify a token intended for admin/BFF routes (``aud=swg-admin-api``)."""
    return await verify_token_with_fallback_async(
        token,
        default_tenant=default_tenant,
        expected_audience=config.JWT_AUDIENCE_ADMIN,
    )


async def verify_classify_token_async(token: str, *, default_tenant: str = "global") -> Identity:
    """Verify a token intended for POST /classify (``aud=swg-classify``)."""
    return await verify_token_with_fallback_async(
        token,
        default_tenant=default_tenant,
        expected_audience=config.JWT_AUDIENCE_CLASSIFY,
    )


_DEV_FALLBACK_WARNING = (
    "[INSECURE_DEV_FALLBACK] DEV_MODE=true: missing or invalid jwt_token; "
    "using tenant_id=dev user_id=anonymous. Set DEV_MODE=false in production."
)


def _production_environment() -> bool:
    """True when ENVIRONMENT indicates a production deployment."""
    env = (config.ENVIRONMENT or "").strip().lower()
    return env in ("production", "prod")


def _dev_fallback_allowed() -> bool:
    """Insecure classify dev fallback is lab-only; blocked when ENVIRONMENT is production."""
    return config.DEV_MODE and not _production_environment()


# ---------- FastAPI identity dependencies ----------
def _jwt_from_authorization_header(request: Request) -> str:
    """Extract Bearer token from ``Authorization`` header, or empty string."""
    auth = request.headers.get("authorization") or request.headers.get("Authorization")
    if not auth:
        return ""
    parts = auth.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return ""
    return parts[1].strip()


def _normalize_jwt_string(raw: object) -> str:
    """Strip whitespace and optional ``Bearer `` prefix from a jwt_token value."""
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raw = str(raw)
    t = raw.strip()
    if t.lower().startswith("bearer "):
        return t[7:].strip()
    return t


def classify_token_reject_detail(exc: BaseException) -> str:
    """Map verify failures to Missing / Expired / Invalid without leaking internals."""
    cur: BaseException | None = exc
    seen: set[int] = set()
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, jwt.ExpiredSignatureError):
            return "Expired jwt_token"
        cur = cur.__cause__ or getattr(cur, "__context__", None)
    return "Invalid jwt_token"


_ENVOY_WASM_SERVICE_SUB = "envoy-wasm"


async def require_envoy_wasm_identity(request: Request) -> Identity:
    """Classify-audience JWT whose ``sub`` is exactly ``envoy-wasm``.

    Never applies the DEV_MODE anonymous fallback (any environment). Used by
    filter-only routes such as ``POST /audit/edge-decisions``.
    """
    jwt_token = ""
    try:
        body = await request.json()
        if isinstance(body, dict):
            jwt_token = _normalize_jwt_string(body.get("jwt_token"))
    except Exception:
        logger.debug("edge identity: body jwt_token unavailable", exc_info=True)

    if not jwt_token:
        jwt_token = _normalize_jwt_string(_jwt_from_authorization_header(request))

    if not jwt_token or is_placeholder_classify_jwt(jwt_token):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing jwt_token")

    try:
        identity = await verify_classify_token_async(jwt_token, default_tenant="global")
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=classify_token_reject_detail(exc),
        ) from exc

    if (identity.user_id or "").strip() != _ENVOY_WASM_SERVICE_SUB:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Wasm service identity required",
        )
    set_identity_context(identity.tenant_id, identity.user_id)
    return identity


async def get_current_identity(request: Request) -> Identity:
    """FastAPI dependency: resolve identity from body ``jwt_token`` or Bearer header.

    Side effects:
        Sets identity context vars; may log warnings in ``DEV_MODE``.

    Raises:
        HTTPException: 401 when token is missing/invalid (except DEV_MODE fallback).
    """
    jwt_token = ""
    try:
        body = await request.json()
        if isinstance(body, dict):
            jwt_token = _normalize_jwt_string(body.get("jwt_token"))
    except ValueError:
        # No JSON body (empty on GET and most admin calls, or another content type) is normal: the
        # Authorization header is used. It was logged as a warning with a full traceback on every
        # such request (proof33 run 5 sidecar logs).
        logger.debug("Request body is not JSON; jwt_token comes from the Authorization header")
    except Exception:
        logger.warning("Failed to read the request body for jwt_token", exc_info=True)

    if not jwt_token:
        jwt_token = _normalize_jwt_string(_jwt_from_authorization_header(request))

    if not jwt_token or is_placeholder_classify_jwt(jwt_token):
        if _dev_fallback_allowed():
            logger.warning(
                _DEV_FALLBACK_WARNING
                + " Reason: jwt_token missing from JSON body and no Authorization: Bearer header."
            )
            identity = Identity(tenant_id="dev", user_id="anonymous", claims={}, roles=[])
            set_identity_context(identity.tenant_id, identity.user_id)
            return identity
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing jwt_token")

    try:
        identity = await verify_classify_token_async(jwt_token, default_tenant="global")
    except Exception as exc:
        if _dev_fallback_allowed():
            logger.warning("%s Verification error: %s", _DEV_FALLBACK_WARNING, exc)
            identity = Identity(tenant_id="dev", user_id="anonymous", claims={}, roles=[])
            set_identity_context(identity.tenant_id, identity.user_id)
            return identity
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=classify_token_reject_detail(exc),
        ) from exc
    set_identity_context(identity.tenant_id, identity.user_id)
    logger.info("Authenticated identity sub=%s tenant=%s", identity.user_id, identity.tenant_id)
    return identity


def principal_satisfies_admin_required_role(principal: Identity, required_role: str) -> bool:
    """Backward-compatible alias for the canonical RBAC matrix."""
    from .rbac import principal_has_required_role

    return principal_has_required_role(principal, required_role)


def require_role(required_role: str) -> Callable[..., Any]:
    """FastAPI Depends factory — delegates to ``rbac.require_role``."""
    from .rbac import require_role as _rbac_require_role

    return _rbac_require_role(required_role)
