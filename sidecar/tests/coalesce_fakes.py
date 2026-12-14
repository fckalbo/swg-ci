"""Fake Redis for the classify coalescer tests (W2-C): the commands it uses, with TTLs on a manual clock."""

from __future__ import annotations

import json
from typing import Any

import pytest

from sidecar.app import classify_inflight, config


class ClockRedis:
    """``get``/``set`` (``nx``, ``ex``)/``expire``/``exists``/``delete``; a key dies when ``now`` reaches its TTL."""

    def __init__(self) -> None:
        self.now = 0.0
        self._data: dict[str, tuple[str, float | None]] = {}
        self.writes: list[str] = []

    def advance(self, seconds: float) -> None:
        self.now += seconds

    def _live(self, key: str) -> str | None:
        item = self._data.get(key)
        if item is None:
            return None
        value, until = item
        if until is not None and self.now >= until:
            del self._data[key]
            return None
        return value

    def ttl_left(self, key: str) -> float | None:
        if self._live(key) is None:
            return None
        until = self._data[key][1]
        return None if until is None else until - self.now

    async def get(self, key: str) -> str | None:
        return self._live(key)

    async def mget(self, keys: list[str], *more: str) -> list[str | None]:
        return [self._live(k) for k in [*keys, *more]]

    async def incr(self, key: str) -> int:
        value = int(self._live(key) or 0) + 1
        until = self._data[key][1] if key in self._data else None
        self._data[key] = (str(value), until)
        return value

    async def set(self, key: str, value: Any, nx: bool = False, ex: int | None = None) -> bool | None:
        if nx and self._live(key) is not None:
            return None
        self._data[key] = (str(value), self.now + ex if ex else None)
        self.writes.append(key)
        return True

    async def expire(self, key: str, seconds: int) -> bool:
        if self._live(key) is None:
            return False
        self._data[key] = (self._data[key][0], self.now + seconds)
        return True

    async def exists(self, key: str) -> int:
        return 1 if self._live(key) is not None else 0

    async def delete(self, *keys: str) -> int:
        return sum(1 for k in keys if self._data.pop(k, None) is not None)


def result_key(key: str) -> str:
    return f"swg:classify:result:{key}"


def inflight_key(key: str) -> str:
    return f"swg:classify:inflight:{key}"


def generation_key(tenant: str) -> str:
    """The policy generation that admin list and override changes bump (``policy/cache_invalidation.py``)."""
    return f"tenant:{tenant}:swg:policy_generation"


def stored_payload(r: ClockRedis, key: str) -> dict[str, Any] | None:
    raw = r._live(result_key(key))
    return None if raw is None else json.loads(raw)


async def _passthrough(func, *args, **kwargs):
    return await func(*args, **kwargs)


@pytest.fixture
def clock_redis(monkeypatch: pytest.MonkeyPatch) -> ClockRedis:
    """Install a ``ClockRedis`` for the coalescer, Redis coalescing on, the breaker out of the way."""
    r = ClockRedis()
    monkeypatch.setattr(config, "CLASSIFY_REDIS_COALESCE", True)
    monkeypatch.setattr(config, "CLASSIFY_COALESCE_RESULT_TTL_SECONDS", 5)
    monkeypatch.setattr(config, "CLASSIFY_COALESCE_LOCK_TTL_SECONDS", 5)
    monkeypatch.setattr(config, "CLASSIFY_COALESCE_WAIT_TIMEOUT_SECONDS", 1.5)
    monkeypatch.setattr(config, "CLASSIFY_COALESCE_POLL_INTERVAL_SECONDS", 0.01)
    monkeypatch.setattr(classify_inflight.database, "redis_client", r)
    monkeypatch.setattr(classify_inflight.circuit_breaker, "call", _passthrough)
    classify_inflight._inflight.clear()
    yield r
    classify_inflight._inflight.clear()


def body_of(result: Any) -> dict[str, Any]:
    """JSON body of a classify result (dict, ``JSONResponse`` or ``Response``)."""
    if isinstance(result, dict):
        return result
    return json.loads(bytes(result.body).decode("utf-8"))
