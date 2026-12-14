"""W2-PF23 / N13: every Activity row for an override must carry ``reason: override``.

Attempt 8: ``example.org`` with a ``block`` override — 2 of 5 rows had
``decided_by: override``, ``ai_used: false``, but ``reason: null`` (the inner HTTPS
request and one CONNECT). ``rbi`` and ``allow`` rows carried the reason.

Cause under test: ``PolicyService`` queues Activity with ``reason=override``, but the
classify coalesce waiter path (``_schedule_coalesced_activity``) builds a second row
from the response body. Block (and allow) override responses omit ``reason``, so a
waiter stores ``reason: null``. RBI responses already include a reason field and are
also marked unshareable, so they stayed green.
"""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from fastapi import BackgroundTasks

from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import classifier_routes
from sidecar.app import database as database_mod
from sidecar.app.models import ClassifyRequest
from sidecar.app.policy.deps import set_classifier_facade
from sidecar.app.policy.models import PolicyOutcome
from sidecar.app.policy.service import PolicyService
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_pf21_override_decided_by import _queued_activity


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


def _kwargs(url: str, method: str = "GET") -> dict:
    return {
        "url": url,
        "safe_url": classifier.sanitize_url_for_logging(url),
        "method": method,
        "ja3_hash": "",
        "user_id": "tester",
        "peer_ip": "127.0.0.1",
        "identity": _identity(),
        "classify_request": ClassifyRequest(url=url, method=method),
        "background_tasks": BackgroundTasks(),
        "_timing": None,
    }


@pytest.mark.parametrize(
    "verdict,method,url,expected_outcome,expected_response_verdict",
    [
        ("block", "CONNECT", "https://example.org:443", PolicyOutcome.BLOCK, "block"),
        ("block", "GET", "https://example.org/w8-n6-https", PolicyOutcome.BLOCK, "block"),
        ("allow", "CONNECT", "https://www.iana.org:443", PolicyOutcome.ALLOW, "allow"),
        ("allow", "GET", "http://www.iana.org/w8-n6-http", PolicyOutcome.ALLOW, "allow"),
        ("rbi", "CONNECT", "https://example.net:443", PolicyOutcome.ALLOW, "rbi"),
        ("rbi", "GET", "http://example.net/w8-n6-http", PolicyOutcome.ALLOW, "rbi"),
    ],
)
@pytest.mark.asyncio
async def test_override_activity_reason_on_connect_and_inner(
    monkeypatch: pytest.MonkeyPatch,
    verdict: str,
    method: str,
    url: str,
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

    kwargs = _kwargs(url, method=method)
    decision = await PolicyService.evaluate_preamble(**kwargs)
    assert decision.outcome == expected_outcome
    assert decision.response["verdict"] == expected_response_verdict
    # Response body must carry a reason so coalesce waiters can log it (N13).
    # Allow/block use ``override``; rbi keeps its timing token ``override_rbi`` but
    # Activity still stores ``reason: override`` (attempt 8 evidence).
    body_reason = decision.response.get("reason")
    if verdict == "rbi":
        assert body_reason in {"override", "override_rbi"}, decision.response
    else:
        assert body_reason == "override", decision.response
    assert decision.response.get("decided_by") == "override", decision.response

    logged = _queued_activity(kwargs["background_tasks"])
    assert logged["decided_by"] == "override", logged
    assert logged["ai_used"] is False, logged
    assert logged.get("reason") == "override", logged


@pytest.mark.parametrize("verdict", ["block", "allow", "rbi"])
def test_coalesced_waiter_activity_keeps_override_reason(verdict: str) -> None:
    """Simulate the classify coalesce waiter: Activity is built only from the response."""
    if verdict == "rbi":
        body = {
            "verdict": "rbi",
            "score": 0.55,
            "reason": "override",
            "decided_by": "override",
            "override": True,
            "redirect_url": "https://rbi.example/s/1",
        }
    elif verdict == "allow":
        body = {
            "verdict": "allow",
            "score": 0.0,
            "reason": "override",
            "decided_by": "override",
            "override": True,
        }
    else:
        body = {
            "verdict": "block",
            "score": 1.0,
            "reason": "override",
            "decided_by": "override",
            "override": True,
            "block_html": "<html>blocked</html>",
        }

    tasks = BackgroundTasks()
    classifier_routes._schedule_coalesced_activity(
        result=body,
        background_tasks=tasks,
        url="https://example.org/inner",
        ja3_hash="",
        user_id="tester",
        peer_ip="10.0.0.2",
        channel="web",
        tenant_id="global",
        request=type("R", (), {"headers": {}})(),
    )
    logged = _queued_activity(tasks)
    assert logged["decided_by"] == "override", logged
    assert logged.get("reason") == "override", logged
    assert logged["ai_used"] is False, logged
    assert logged["verdict"] == verdict


@pytest.mark.asyncio
async def test_block_override_response_includes_reason_for_waiters(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Pin attempt-8 N13: block override body must not omit reason (waiter path)."""
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value="block"))
    kwargs = _kwargs("https://example.org/w8-n6-https", method="GET")
    decision = await PolicyService.evaluate_preamble(**kwargs)
    assert decision.outcome == PolicyOutcome.BLOCK
    body = decision.response
    # What a coalesce waiter sees:
    assert body.get("decided_by") == "override"
    assert body.get("reason") == "override", (
        "block override response lacks reason — coalesce waiters log reason=null (N13)"
    )
