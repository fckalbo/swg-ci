"""Central Redis invocation with circuit breaker and fast-fail when degraded."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar

import redis.exceptions

try:
    from ..circuit_breaker import CIRCUIT_OPEN, circuit_breaker
except ImportError:
    from circuit_breaker import CIRCUIT_OPEN, circuit_breaker

from . import database

T = TypeVar("T")


class RedisUnavailableError(RuntimeError):
    """Raised when the shared Redis client was never initialized."""


class RedisCircuitOpenError(RuntimeError):
    """Raised when the circuit breaker is open (Redis considered unhealthy)."""


# Errors that mean "Redis is not answering" as opposed to a bug: redis-py's ConnectionError (refused,
# unresolvable host, auth refused, loading) and TimeoutError, the breaker's 0.5 s asyncio timeout, an
# open breaker, no client. A ResponseError (wrong type, bad script) is not in it.
REDIS_OUTAGE_ERRORS: tuple[type[BaseException], ...] = (
    redis.exceptions.ConnectionError,
    redis.exceptions.TimeoutError,
    asyncio.TimeoutError,
    RedisCircuitOpenError,
    RedisUnavailableError,
)


async def redis_call(func: Callable[..., Awaitable[T]], *args: Any, **kwargs: Any) -> T:
    """Run an async Redis coroutine through the shared circuit breaker.

    Args:
        func: Async callable (e.g. bound ``redis_client.smembers``).
        *args, **kwargs: Forwarded to ``func``.

    Returns:
        Redis command result.

    Raises:
        RedisUnavailableError: ``database.redis_client`` is None.
        RedisCircuitOpenError: Breaker is open after repeated failures/timeouts.
        redis.exceptions.RedisError: Propagated when breaker is closed.
        asyncio.TimeoutError: Propagated when breaker is closed.
    """
    if database.redis_client is None:
        raise RedisUnavailableError("Redis client not initialized")

    async def _run() -> T:
        return await func(*args, **kwargs)

    result = await circuit_breaker.call(_run)
    if result is CIRCUIT_OPEN:
        raise RedisCircuitOpenError("Redis circuit breaker is open")
    return result


async def redis_call_or_none(func: Callable[..., Awaitable[T]], *args: Any, **kwargs: Any) -> T | None:
    """Like ``redis_call`` but returns ``None`` when Redis is unavailable or circuit is open."""
    try:
        return await redis_call(func, *args, **kwargs)
    except (RedisUnavailableError, RedisCircuitOpenError):
        return None
