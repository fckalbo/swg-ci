"""W2-PF21 / N7: Activity records override verdicts as ``decided_by=override``, not AI.

Proof attempt 7 (Lite, AI off): every ``rbi`` override was logged ``decided_by: ai``,
``ai_used: true``, ``reason: null``. Allow and block overrides already said ``override``.
"""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from fastapi import BackgroundTasks

from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import database as database_mod
from sidecar.app.models import ClassifyRequest
from sidecar.app.policy.deps import set_classifier_facade
from sidecar.app.policy.models import PolicyOutcome
from sidecar.app.policy.service import PolicyService
from sidecar.tests.conftest import FakeRedis


@pytest.fixture(autouse=True)
def _policy_jwt_keys(jwt_key_paths):
    yield


@pytest.fixture(autouse=True)
def _wire_classifier_facade():
    set_classifier_facade(classifier)
    yield


async def _passthrough_redis_call(fn, *args, **kwargs):
    return await fn(*args, **kwargs)


@pytest.fixture(autouse=True)
def _batch_from_override(monkeypatch: pytest.MonkeyPatch):
    from sidecar.app.policy import repository

    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough_redis_call))

    async def _load(cls, url, *, tenant_id=None, include_whitelist=True, redis_errors=None):
        override = await classifier.get_override()
        return repository.PolicyRedisBatch(
            domain_blocklisted=False,
            domain_whitelisted=False,
            override=override,
        )

    monkeypatch.setattr(repository.PolicyRedisBatch, "load", classmethod(_load))
    yield


def _identity() -> auth_mod.Identity:
    return auth_mod.Identity(tenant_id="global", user_id="tester", claims={}, roles=[])


def _kwargs(url: str = "https://ovr.example/path") -> dict:
    return {
        "url": url,
        "safe_url": classifier.sanitize_url_for_logging(url),
        "method": "GET",
        "ja3_hash": "",
        "user_id": "tester",
        "peer_ip": "127.0.0.1",
        "identity": _identity(),
        "classify_request": ClassifyRequest(url=url, method="GET"),
        "background_tasks": BackgroundTasks(),
        "_timing": None,
    }


def _queued_activity(background_tasks: BackgroundTasks) -> dict:
    """Starlette queues ``add_task``; unit tests never drain it — read the kwargs."""
    for item in background_tasks.tasks:
        # Starlette 0.27+: (func, args, kwargs); older: BackgroundTask
        if isinstance(item, tuple) and len(item) >= 3:
            func, _args, kwargs = item[0], item[1], item[2]
        else:
            func = getattr(item, "func", None)
            kwargs = getattr(item, "kwargs", {}) or {}
        name = getattr(func, "__name__", "") or getattr(getattr(func, "__func__", None), "__name__", "")
        if "log_and_update_wildcard" in name or kwargs.get("decided_by") is not None:
            return dict(kwargs)
    raise AssertionError(f"no Activity write queued: {background_tasks.tasks!r}")


@pytest.mark.parametrize(
    "verdict,expected_outcome,expected_response_verdict",
    [
        ("allow", PolicyOutcome.ALLOW, "allow"),
        ("block", PolicyOutcome.BLOCK, "block"),
        ("rbi", PolicyOutcome.ALLOW, "rbi"),
    ],
)
@pytest.mark.asyncio
async def test_override_activity_is_never_ai(
    monkeypatch: pytest.MonkeyPatch,
    verdict: str,
    expected_outcome: PolicyOutcome,
    expected_response_verdict: str,
) -> None:
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=verdict))
    if verdict == "rbi":
        from sidecar.app import rbi_service

        monkeypatch.setattr(
            rbi_service,
            "begin_saas_rbi_launch",
            AsyncMock(
                return_value={
                    "status": "preparing",
                    "redirect_url": "https://rbi.example/s/1",
                    "connect_url": "https://rbi.example/s/1",
                    "preparing_html": "<html>Preparing</html>",
                    "active": 1,
                    "max_sessions": 2,
                }
            ),
        )

    kwargs = _kwargs()
    decision = await PolicyService.evaluate_preamble(**kwargs)
    assert decision.outcome == expected_outcome
    assert decision.response["verdict"] == expected_response_verdict
    logged = _queued_activity(kwargs["background_tasks"])
    assert logged["decided_by"] == "override", logged
    assert logged["ai_used"] is False, logged
    assert logged.get("reason") == "override", logged
    assert logged["verdict"] == expected_response_verdict