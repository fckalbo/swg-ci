"""W3-S1 F-151: without Redis, enrolment uses a stricter per-process share of the limit."""

from __future__ import annotations

import logging

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.pilot import store as pilot_store


@pytest.fixture(autouse=True)
def _clean_limiter():
    pilot_store._reset_in_process_enroll_limiter_for_tests()
    yield
    pilot_store._reset_in_process_enroll_limiter_for_tests()


@pytest.mark.asyncio
async def test_enrol_limit_without_redis_is_stricter_shared_share(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(config_mod, "PILOT_ENROLL_RATE_LIMIT_PER_HOUR", 10)
    monkeypatch.setattr(config_mod, "GUNICORN_WORKERS", 4, raising=False)
    monkeypatch.setattr(database_mod, "redis_client", None)

    # Stricter share: 10 // 4 = 2 per process.
    expected = max(1, 10 // 4)
    assert expected == 2

    with caplog.at_level(logging.WARNING):
        for _ in range(expected):
            await pilot_store.enforce_enroll_rate_limit("10.213.0.9")
        with pytest.raises(PermissionError, match="rate limit"):
            await pilot_store.enforce_enroll_rate_limit("10.213.0.9")

    assert any(
        "stricter" in r.getMessage().lower() or "worker" in r.getMessage().lower()
        for r in caplog.records
    ), f"must log that the Redis-down limit is the stricter shared share; saw {[r.getMessage() for r in caplog.records]}"
