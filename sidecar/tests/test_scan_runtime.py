"""File scanning on/off + mode at runtime (Redis, cached), install env as default."""

from __future__ import annotations

import asyncio

import pytest

from sidecar.app import config, database
from sidecar.app.scan import runtime


class _Redis:
    def __init__(self):
        self.kv = {}
        self.gets = 0

    async def get(self, k):
        self.gets += 1
        return self.kv.get(k)

    async def set(self, k, v):
        self.kv[k] = v


@pytest.fixture()
def redis(monkeypatch):
    r = _Redis()
    monkeypatch.setattr(database, "redis_client", r, raising=False)
    monkeypatch.setattr(config, "FF_FILE_SCAN_ENABLED", False, raising=False)
    monkeypatch.setattr(config, "SCAN_FAIL_MODE", "detect_only", raising=False)
    runtime._cache.update(at=0.0, doc=None)
    return r


def test_install_defaults_until_admin_changes(redis):
    eff = asyncio.run(runtime.effective())
    assert eff["enabled"] is False and eff["mode"] == "detect_only" and eff["source"] == "install"


def test_admin_switch_applies_and_is_cached(redis):
    asyncio.run(runtime.save(enabled=True, mode="block", actor="sa"))
    assert asyncio.run(runtime.enabled()) is True and asyncio.run(runtime.mode()) == "block"
    n = redis.gets
    for _ in range(20):
        asyncio.run(runtime.enabled())
    assert redis.gets == n


def test_invalid_mode_refused(redis):
    with pytest.raises(ValueError):
        asyncio.run(runtime.save(enabled=True, mode="nuke", actor="sa"))


def test_redis_error_keeps_last_value(redis, monkeypatch):
    asyncio.run(runtime.save(enabled=True, mode="detect_only", actor="sa"))
    assert asyncio.run(runtime.enabled()) is True

    async def boom(_k):
        raise ConnectionError("redis down")

    monkeypatch.setattr(redis, "get", boom)
    runtime._cache["at"] = 0.0
    assert asyncio.run(runtime.enabled()) is True


def test_scan_skips_when_switched_off(redis):
    from sidecar.app.scan import service

    out = asyncio.run(service.scan_payload(b"hello"))
    assert out["verdict"] == "skipped" and out.get("reason") == "file_scan_disabled"
