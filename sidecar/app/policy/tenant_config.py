"""Per-tenant policy configuration stored in Redis."""

from __future__ import annotations

import logging

from .. import config, database
from ..auth import get_tenant_key

logger = logging.getLogger(__name__)


async def get_tenant_fail_open(tenant_id: str) -> bool:
    """Return tenant fail-open flag; falls back to global ``config.FAIL_OPEN``."""
    if database.redis_client is None:
        return config.fail_open_on_degraded()
    key = get_tenant_key("swg:tenant_config", tenant_id=tenant_id)
    try:
        raw = await database.redis_client.hget(key, "fail_open")
    except Exception as exc:
        logger.warning("tenant fail_open read failed tenant=%s: %s", tenant_id, exc)
        return config.fail_open_on_degraded()
    if raw is None:
        return config.fail_open_on_degraded()
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode()
    return str(raw).lower() in ("1", "true", "yes")


async def set_tenant_fail_open(tenant_id: str, fail_open: bool) -> None:
    """Persist tenant fail-open override in Redis."""
    if database.redis_client is None:
        raise RuntimeError("Redis unavailable")
    key = get_tenant_key("swg:tenant_config", tenant_id=tenant_id)
    value = "true" if fail_open else "false"
    await database.redis_client.hset(key, "fail_open", value)
