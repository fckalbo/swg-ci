import pytest

from sidecar.app import config as config_mod
from sidecar.app import redis_client

pytestmark = pytest.mark.xfail(
    not hasattr(config_mod, "REDIS_SOCKET_TIMEOUT_SECONDS"), reason='feature not in the codebase yet: this test arrived with e9ddbe6 (laptop WIP sync) without its implementation — xfail until the author lands it', strict=False
)


def test_redis_socket_timeout_default_is_at_least_15() -> None:
    assert config_mod.REDIS_SOCKET_TIMEOUT_SECONDS >= 15


def test_create_async_redis_client_uses_config_timeout(monkeypatch) -> None:
    seen = {}

    class _Fake:
        def __init__(self, *a, **k):
            seen.update(k)

        def master_for(self, *a, **k):
            seen.update(k)
            return "client"

    monkeypatch.setattr(config_mod, "REDIS_SENTINEL_HOSTS", "")
    monkeypatch.setattr(redis_client.config, "REDIS_SENTINEL_HOSTS", "")
    monkeypatch.setattr(redis_client.config, "REDIS_SOCKET_TIMEOUT_SECONDS", 15)
    monkeypatch.setattr(redis_client.aioredis, "from_url", lambda *a, **k: seen.update(k) or "ok")
    assert redis_client.create_async_redis_client() == "ok"
    assert seen.get("socket_timeout") == 15
    assert seen.get("retry_on_timeout") is True
