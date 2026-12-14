"""REDIS_PASSWORD must not need embedding in REDIS_URL (base64 / + break URLs)."""

from __future__ import annotations

from sidecar.app import redis_client


def test_from_url_gets_password_kwarg_when_url_has_no_userinfo(monkeypatch) -> None:
    seen: dict = {}

    def _fake_from_url(url, **kwargs):
        seen["url"] = url
        seen.update(kwargs)
        return "client"

    monkeypatch.setattr(redis_client.config, "REDIS_SENTINEL_HOSTS", "")
    monkeypatch.setattr(redis_client.config, "REDIS_URL", "redis://redis-master:6379/0")
    monkeypatch.setattr(redis_client.config, "REDIS_PASSWORD", "abc/def+ghi==")
    monkeypatch.setattr(redis_client.config, "REDIS_MAX_CONNECTIONS", 8)
    monkeypatch.setattr(redis_client.aioredis, "from_url", _fake_from_url)

    assert redis_client.create_async_redis_client() == "client"
    assert seen["url"] == "redis://redis-master:6379/0"
    assert seen["password"] == "abc/def+ghi=="
    assert seen.get("protocol") == 2


def test_password_kwarg_skipped_when_url_already_has_userinfo(monkeypatch) -> None:
    seen: dict = {}

    def _fake_from_url(url, **kwargs):
        seen["url"] = url
        seen.update(kwargs)
        return "client"

    monkeypatch.setattr(redis_client.config, "REDIS_SENTINEL_HOSTS", "")
    monkeypatch.setattr(redis_client.config, "REDIS_URL", "redis://:already@redis-master:6379/0")
    monkeypatch.setattr(redis_client.config, "REDIS_PASSWORD", "abc/def+ghi==")
    monkeypatch.setattr(redis_client.config, "REDIS_MAX_CONNECTIONS", 8)
    monkeypatch.setattr(redis_client.aioredis, "from_url", _fake_from_url)

    assert redis_client.create_async_redis_client() == "client"
    assert "password" not in seen
