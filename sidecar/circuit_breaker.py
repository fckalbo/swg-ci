"""Redis circuit breaker: fail-fast when Redis is unhealthy (used by classify path)."""

import asyncio
import time
import redis
from prometheus_client import REGISTRY, Counter, Gauge

CIRCUIT_OPEN = object()


def _registered(name: str):
    """Return existing collector when module is loaded under two import paths."""
    return REGISTRY._names_to_collectors.get(name)  # noqa: SLF001


def _gauge(name: str, documentation: str) -> Gauge:
    existing = _registered(name)
    if existing is not None:
        return existing  # type: ignore[return-value]
    return Gauge(name, documentation)


def _counter(name: str, documentation: str) -> Counter:
    existing = _registered(name)
    if existing is not None:
        return existing  # type: ignore[return-value]
    return Counter(name, documentation)


swg_redis_circuit_breaker_state = _gauge(
    "swg_redis_circuit_breaker_state",
    "Circuit breaker state (0=CLOSED, 1=OPEN, 2=HALF_OPEN)",
)

swg_redis_circuit_breaker_open_total = _counter(
    "swg_redis_circuit_breaker_open_total",
    "Total times Redis circuit breaker skipped a Redis call because the circuit was OPEN",
)

class RedisCircuitBreaker:
    """Async circuit breaker wrapping Redis calls with OPEN/HALF_OPEN/CLOSED states."""

    CLOSED = 0
    OPEN = 1
    HALF_OPEN = 2
    FAILURE_WINDOW_SECONDS = 30
    OPEN_DURATION_SECONDS = 30
    FAILURE_THRESHOLD = 5
    REDIS_TIMEOUT_SECONDS = 0.5

    def __init__(self):
        """Initialize breaker in CLOSED state and zero failure counters."""
        self.state = self.CLOSED
        self.failure_count = 0
        self.last_failure_time = 0.0
        self.open_until = 0.0
        self._set_state(self.CLOSED)

    def _set_state(self, state: int):
        """Update internal state and Prometheus gauge."""
        self.state = state
        swg_redis_circuit_breaker_state.set(state)

    def _record_failure(self, now: float):
        """Increment failure window; open circuit when threshold exceeded."""
        if self.state == self.HALF_OPEN:
            self.open_until = now + self.OPEN_DURATION_SECONDS
            self._set_state(self.OPEN)
            self.failure_count = 0
            self.last_failure_time = now
            return

        if now - self.last_failure_time > self.FAILURE_WINDOW_SECONDS:
            self.failure_count = 1
        else:
            self.failure_count += 1
        self.last_failure_time = now

        if self.failure_count >= self.FAILURE_THRESHOLD:
            self.open_until = now + self.OPEN_DURATION_SECONDS
            self._set_state(self.OPEN)
            self.failure_count = 0

    async def call(self, redis_func, *args, **kwargs):
        """Invoke ``redis_func`` with timeout; return ``CIRCUIT_OPEN`` when open or after failures.

        Args:
            redis_func: Awaitable Redis coroutine factory.
            *args, **kwargs: Passed through to ``redis_func``.

        Returns:
            Coroutine result, or ``CIRCUIT_OPEN`` sentinel when the circuit is open.

        Raises:
            redis.exceptions.ConnectionError, TimeoutError, asyncio.TimeoutError: When not OPEN.
        """
        now = time.monotonic()
        if self.state == self.OPEN:
            if now < self.open_until:
                swg_redis_circuit_breaker_open_total.inc()
                return CIRCUIT_OPEN
            self._set_state(self.HALF_OPEN)

        try:
            result = await asyncio.wait_for(
                redis_func(*args, **kwargs), timeout=self.REDIS_TIMEOUT_SECONDS
            )
            if self.state == self.HALF_OPEN:
                self._set_state(self.CLOSED)
            self.failure_count = 0
            self.last_failure_time = 0.0
            return result
        except (redis.exceptions.ConnectionError, redis.exceptions.TimeoutError, asyncio.TimeoutError):
            self._record_failure(now)
            if self.state == self.OPEN:
                swg_redis_circuit_breaker_open_total.inc()
                return CIRCUIT_OPEN
            raise


circuit_breaker = RedisCircuitBreaker()
