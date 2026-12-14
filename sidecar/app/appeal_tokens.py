"""Signed appeal tokens and CSRF helpers for public ``POST /appeal``."""

from __future__ import annotations

import secrets
from urllib.parse import urlparse

import jwt
from fastapi import HTTPException, Request, status

from . import config
from .jwt_support import decode_local_service_jwt


def generate_csrf_token() -> str:
    """Opaque CSRF value bound into the appeal JWT and replayed in the form."""
    return secrets.token_urlsafe(24)


def canonical_appeal_url(url: str) -> str:
    """Appeal binding URL: scheme, host and path only (no query, no fragment)."""
    raw = (url or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw)
    path = parsed.path or "/"
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}{path}"
    return raw.split("?", 1)[0].split("#", 1)[0]


def _origin_for_url(url: str) -> str | None:
    parsed = urlparse((url or "").strip())
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}".lower()
    return None


def issue_appeal_token(*, tenant_id: str, user_id: str, url: str, csrf_token: str) -> str:
    """Mint a short-lived JWT authorizing one appeal for the blocked URL.

  Binds: ``tenant_id``, ``user_id`` (sub), canonical ``url``, and ``csrf``. Single-use via ``jti``.
  Valid for ``APPEAL_TOKEN_TTL_SECONDS`` (default 3600s).
    """
    from datetime import datetime, timedelta, timezone

    from .jwt_support import infer_signing_algorithm_from_private_pem
    from .jwt_tokens import _load_jwt_private_key

    canonical = canonical_appeal_url(url)
    now = datetime.now(timezone.utc)
    jti = secrets.token_urlsafe(18)
    payload = {
        "sub": (user_id or "anonymous").strip() or "anonymous",
        "tenant_id": (tenant_id or "global").strip() or "global",
        "url": canonical,
        "csrf": (csrf_token or "").strip(),
        "jti": jti,
        "typ": "appeal",
        "aud": config.JWT_AUDIENCE_APPEAL,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=config.APPEAL_TOKEN_TTL_SECONDS)).timestamp()),
    }
    if config.JWT_ISSUER:
        payload["iss"] = config.JWT_ISSUER
    pem = _load_jwt_private_key()
    algorithm = infer_signing_algorithm_from_private_pem(pem)
    token = jwt.encode(payload, pem, algorithm=algorithm)
    if isinstance(token, bytes):
        token = token.decode("utf-8")
    return token


def verify_appeal_token(token: str, *, csrf_token: str, url: str, public_key_pem: str) -> tuple[str, str, str, int]:
    """
    Validate appeal JWT + CSRF double-submit + URL binding.

    Returns ``(tenant_id, user_id, jti, exp)``.
    """
    raw = (token or "").strip()
    if not raw:
        raise ValueError("appeal_token required")
    claims = decode_local_service_jwt(
        raw,
        public_key_pem=public_key_pem,
        audience=config.JWT_AUDIENCE_APPEAL,
        issuer=config.JWT_ISSUER or None,
    )
    if str(claims.get("typ") or "") != "appeal":
        raise ValueError("invalid appeal token type")
    bound_url = canonical_appeal_url(str(claims.get("url") or ""))
    submitted_url = canonical_appeal_url(url or "")
    if not bound_url or bound_url != submitted_url:
        raise ValueError("appeal url mismatch")
    bound_csrf = str(claims.get("csrf") or "").strip()
    submitted_csrf = (csrf_token or "").strip()
    if not bound_csrf or not submitted_csrf or bound_csrf != submitted_csrf:
        raise ValueError("csrf mismatch")
    tenant_id = str(claims.get("tenant_id") or "global").strip() or "global"
    user_id = str(claims.get("sub") or "anonymous").strip() or "anonymous"
    jti = str(claims.get("jti") or "").strip()
    if not jti:
        raise ValueError("appeal jti missing")
    try:
        exp = int(claims.get("exp") or 0)
    except (TypeError, ValueError):
        exp = 0
    return tenant_id, user_id, jti, exp


def _appeal_gateway_origins() -> set[str]:
    allowed: set[str] = set()
    base = (config.APPEAL_BASE_URL or "").strip().rstrip("/")
    if base:
        origin = _origin_for_url(base)
        if origin:
            allowed.add(origin)
    return allowed


def validate_appeal_origin(request: Request, *, bound_url: str) -> None:
    """
    Allow appeal POST when Origin/Referer is the gateway (``APPEAL_BASE_URL``) or the blocked URL's origin.

    The signed appeal token is the primary authoriser; this check stops unrelated sites driving the form.
    """
    allowed = _appeal_gateway_origins()
    blocked_origin = _origin_for_url(bound_url)
    if blocked_origin:
        allowed.add(blocked_origin)
    if not allowed:
        host = (request.url.hostname or "").strip().lower()
        scheme = (request.url.scheme or "http").lower()
        if host:
            allowed.add(f"{scheme}://{host}")

    origin = (request.headers.get("origin") or "").strip()
    if origin and origin.lower() != "null":
        if origin.lower() not in allowed:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid Origin")
        return

    referer = (request.headers.get("referer") or request.headers.get("Referer") or "").strip()
    if referer:
        ref = urlparse(referer)
        if ref.scheme and ref.netloc:
            ref_origin = f"{ref.scheme}://{ref.netloc}".lower()
            if ref_origin not in allowed:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid Referer")
            return

    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Origin or Referer required for appeal submission",
    )


async def consume_appeal_token(jti: str, *, exp: int) -> None:
    """Mark an appeal token used (single-use)."""
    from datetime import datetime, timezone

    from . import database
    from .auth import get_tenant_key

    if database.redis_client is None:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Please retry shortly")
    now = int(datetime.now(timezone.utc).timestamp())
    ttl = max(60, int(exp) - now)
    key = get_tenant_key(f"appeal_consumed:{jti}", tenant_id="global")
    ok = await database.redis_client.set(key, "1", nx=True, ex=ttl)
    if not ok:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="appeal token already used")