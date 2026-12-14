"""Rate limits for admin write mutations."""

from __future__ import annotations

import logging
import os

from fastapi import Depends, HTTPException, status

from . import database
from .auth import Identity, require_role

logger = logging.getLogger(__name__)

ADMIN_WRITE_LIMIT_PER_MIN = int(os.getenv("ADMIN_WRITE_RATE_LIMIT_PER_MIN", "60"))


async def enforce_admin_write_limit(principal: Identity) -> None:
    """Increment per-user admin write counter; raise 429 when over limit."""
    if database.redis_client is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate limiting temporarily unavailable",
        )
    tenant = (principal.tenant_id or "global").strip() or "global"
    user = (principal.user_id or "unknown").strip() or "unknown"
    key = f"admin_write_limit:{tenant}:{user}"
    try:
        from .redis_rate_limit import redis_rate_limit_count

        count = await redis_rate_limit_count(key, 60)
    except Exception:
        logger.error("Admin write rate-limit Redis error", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate limiting temporarily unavailable",
        )
    if count > ADMIN_WRITE_LIMIT_PER_MIN:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Admin write rate limit exceeded",
        )


def with_write_limit(required_role: str):
    """FastAPI Depends factory: RBAC role check then admin write rate limit."""

    async def _dep(principal: Identity = Depends(require_role(required_role))) -> Identity:
        await enforce_admin_write_limit(principal)
        return principal

    return _dep
