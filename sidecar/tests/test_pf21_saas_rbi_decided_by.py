"""W2-PF21 round 2 / N7: SaaS isolation must not log Activity as AI when no model ran.

``DLP_SAAS_RBI_HOSTS`` isolation (``hit_type=saas_rbi_host``) goes through
``_rbi_decision`` with no Triton call. Round 1 fixed operator ``override_rbi`` to
``decided_by=override`` / ``ai_used=false``; the configured SaaS host list still
said ``decided_by=ai``, ``ai_used=true``.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import BackgroundTasks

from sidecar.app import classifier
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import rbi_service
from sidecar.app.auth import Identity
from sidecar.app.models import ClassifyRequest
from sidecar.app.policy import deps as policy_deps
from sidecar.app.policy import repository
from sidecar.app.policy.models import PolicyOutcome
from sidecar.app.policy.service import PolicyService, _rbi_decision
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_pf21_override_decided_by import _queued_activity


@pytest.fixture(autouse=True)
def _policy_jwt_keys(jwt_key_paths):
    yield


@pytest.fixture(autouse=True)
def _wire_classifier_facade():
    policy_deps.set_classifier_facade(classifier)
    yield


@pytest.mark.asyncio
async def test_saas_rbi_decision_activity_is_never_ai(monkeypatch: pytest.MonkeyPatch) -> None:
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
    clf = MagicMock()
    clf.log_and_update_wildcard = MagicMock()
    clf._timing_emit = MagicMock()
    tasks = BackgroundTasks()

    decision = await _rbi_decision(
        clf=clf,
        url="https://chatgpt.com/",
        method="GET",
        score=0.55,
        reason="saas_rbi_host",
        hit_type="saas_rbi_host",
        background_tasks=tasks,
        user_id="u1",
        peer_ip="10.0.0.1",
        ja3_hash="",
        channel="web",
        _timing=None,
    )
    assert decision.outcome == PolicyOutcome.ALLOW
    assert decision.response["verdict"] == "rbi"
    # Nearest Activity-known non-AI label (plainReason.js has no saas key): override.
    assert decision.response.get("decided_by") == "override"
    assert decision.response.get("override") is not True

    # Starlette queues add_task; read kwargs the Activity writer will see.
    logged = None
    for item in tasks.tasks:
        if isinstance(item, tuple) and len(item) >= 3:
            func, _args, kwargs = item[0], item[1], item[2]
        else:
            func = getattr(item, "func", None)
            kwargs = getattr(item, "kwargs", {}) or {}
        name = getattr(func, "__name__", "") or ""
        if "log_and_update_wildcard" in name or kwargs.get("decided_by") is not None:
            logged = dict(kwargs)
            break
    assert logged is not None, tasks.tasks
    assert logged["decided_by"] == "override", logged
    assert logged["ai_used"] is False, logged
    assert logged.get("reason") == "saas_rbi_host", logged
    assert logged["verdict"] == "rbi"


@pytest.mark.asyncio
async def test_saas_rbi_host_preamble_activity_is_never_ai(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    monkeypatch.setattr(config_mod, "DLP_SAAS_RBI_HOSTS", frozenset({"chatgpt.com"}))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())

    async def _passthrough(fn, *args, **kwargs):
        return await fn(*args, **kwargs)

    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))

    async def _load(cls, url, *, tenant_id=None, include_whitelist=True, redis_errors=None):
        return repository.PolicyRedisBatch(
            domain_blocklisted=False,
            domain_whitelisted=False,
            override=None,
        )

    monkeypatch.setattr(repository.PolicyRedisBatch, "load", classmethod(_load))
    monkeypatch.setattr(
        rbi_service,
        "begin_saas_rbi_launch",
        AsyncMock(
            return_value={
                "status": "preparing",
                "redirect_url": "https://rbi.example/s/saas",
                "connect_url": "https://rbi.example/s/saas",
                "preparing_html": "<html>Preparing</html>",
                "active": 1,
                "max_sessions": 4,
            }
        ),
    )

    url = "https://chatgpt.com/c/1"
    kwargs = {
        "url": url,
        "safe_url": classifier.sanitize_url_for_logging(url),
        "method": "GET",
        "ja3_hash": "",
        "user_id": "tester",
        "peer_ip": "127.0.0.1",
        "identity": Identity(tenant_id="global", user_id="tester", claims={}, roles=[]),
        "classify_request": ClassifyRequest(url=url, method="GET"),
        "background_tasks": BackgroundTasks(),
        "_timing": None,
    }
    decision = await PolicyService.evaluate_preamble(**kwargs)
    assert decision.hit_type == "saas_rbi_host"
    assert decision.response["verdict"] == "rbi"
    logged = _queued_activity(kwargs["background_tasks"])
    assert logged["decided_by"] == "override", logged
    assert logged["ai_used"] is False, logged
    assert logged.get("reason") == "saas_rbi_host", logged
