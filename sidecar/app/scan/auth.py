"""Bearer-only auth for raw octet-stream /scan/file (no JSON body parse)."""

from __future__ import annotations

import logging

from fastapi import HTTPException, Request, status

from ..auth import (
    Identity,
    _dev_fallback_allowed,
    _jwt_from_authorization_header,
    classify_token_reject_detail,
    set_identity_context,
    verify_classify_token_async,
)

logger = logging.getLogger(__name__)

_DEV_FALLBACK_WARNING = (
    "[INSECURE_DEV_FALLBACK] DEV_MODE=true: missing or invalid Authorization Bearer for /scan/file; "
    "using tenant_id=dev user_id=anonymous."
)


async def require_scan_bearer_identity(request: Request) -> Identity:
    """Resolve identity from ``Authorization: Bearer`` only (octet-stream safe)."""
    jwt_token = _jwt_from_authorization_header(request)
    if not jwt_token:
        if _dev_fallback_allowed():
            logger.warning(_DEV_FALLBACK_WARNING)
            identity = Identity(tenant_id="dev", user_id="anonymous", claims={}, roles=[])
            set_identity_context(identity.tenant_id, identity.user_id)
            return identity
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing Bearer token")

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
    return identity
