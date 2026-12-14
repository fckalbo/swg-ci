"""Atomic Redis rate limiting via Lua (INCR + EXPIRE in one round-trip)."""

from __future__ import annotations

from . import database
from .redis_call import RedisCircuitOpenError, RedisUnavailableError, redis_call

# Increment key; set TTL on first increment only (keys cannot become immortal).
_RATE_LIMIT_LUA = """
local current = redis.call('INCR', KEYS[1])
if tonumber(current) == 1 then
  redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
end
return current
"""


async def redis_rate_limit_count(key: str, window_seconds: int) -> int:
    """Return the current counter for ``key`` after atomic increment + TTL init.

    Raises:
        RedisUnavailableError, RedisCircuitOpenError: When Redis is down or breaker open.
    """
    if database.redis_client is None:
        raise RedisUnavailableError("Redis client not initialized")
    if window_seconds < 1:
        raise ValueError("window_seconds must be >= 1")
    client = database.redis_client
    count = await redis_call(
        client.eval,
        _RATE_LIMIT_LUA,
        1,
        key,
        str(int(window_seconds)),
    )
    return int(count)
