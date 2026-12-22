"""LAB1-CONSOLE-SIGNIN-HANG (W6F): no check is weakened by the Milvus breaker.

For a grey-zone URL (edge score in [EDGE_FETCH_BELOW, EDGE_BLOCK_AT), page text fetched) while
Milvus cannot answer, ``POST /classify`` must give the same verdict as the code before the fix
gave in that state, only faster. Before the fix the lazy connect either outlived the pipeline
timeout (lab1: ``classify_pipeline_timeout``) or raised (``classify_pipeline_error``). Both are the
per-tenant degraded answer: block + fail_closed (fail-closed tenant) or allow (fail-open tenant),
never cacheable. The breaker gives that same answer, with its own reason.

Milvus-only path (HEAVY_AI_IN_DECISION=0): Milvus is the only second opinion, so its absence
gives that degraded answer. Full parallel (=1, round 2 review P2): heavy Triton still decides;
Milvus unavailable is "no similarity boost" (0.0), exactly what a working heavy gave before the
fix when the Milvus search failed. So a URL heavy blocks stays blocked, fail-open or not.
"""

from __future__ import annotations

import asyncio
import time
from unittest.mock import AsyncMock

import numpy as np
import pytest
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import classifier_ml as ml
from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.tests.test_resilience import _patch_resilience_lifespan, _resilience_identity
from sidecar.tests.test_w6f_milvus_breaker import (
    FakeMilvus,
    profile_with_milvus,
    profile_without_milvus,
    reset_milvus_state,
)

GREY_EDGE = 0.995  # default band [0.99, 0.998)
PIPELINE_TIMEOUT = 0.6
# The fields that make the decision the Wasm filter enforces and caches (or not).
VERDICT_FIELDS = ("verdict", "score", "fail_closed", "cacheable", "degraded", "decided_by")


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch):
    reset_milvus_state(monkeypatch)
    monkeypatch.setattr(config_mod, "LAZY_MILVUS_INIT", True)
    monkeypatch.setattr(config_mod, "MILVUS_CONNECT_TIMEOUT_SECONDS", 2.0, raising=False)
    monkeypatch.setattr(config_mod, "MILVUS_BREAKER_COOLDOWN_SECONDS", 300.0, raising=False)
    monkeypatch.setattr(config_mod, "CLASSIFY_PIPELINE_TIMEOUT_SECONDS", PIPELINE_TIMEOUT)
    monkeypatch.setattr(config_mod, "EDGE_FETCH_BELOW", 0.99)
    monkeypatch.setattr(config_mod, "EDGE_BLOCK_AT", 0.998)
    monkeypatch.setattr(classifier.tracing, "get_tracer", lambda: None)
    # Never a real pymilvus connect to "milvus:19530" from a test: a fake that fails at once.
    fake = FakeMilvus()
    fake.install(monkeypatch)
    yield
    fake.stop.set()


def _classify(
    monkeypatch: pytest.MonkeyPatch,
    *,
    fail_open: bool,
    heavy_in_decision: bool,
    edge: float = GREY_EDGE,
    heavy: float = 0.5,
):
    _patch_resilience_lifespan(monkeypatch)
    monkeypatch.setattr(config_mod, "FAIL_OPEN", fail_open)
    monkeypatch.setattr(config_mod, "fail_open_on_degraded", lambda **_k: fail_open)
    monkeypatch.setattr(config_mod, "HEAVY_AI_IN_DECISION", heavy_in_decision)
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "call_triton", AsyncMock(return_value=edge))  # edge
    monkeypatch.setattr(ml, "call_triton", AsyncMock(return_value=heavy))  # heavy (full parallel)
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    monkeypatch.setattr(ml, "fetch_page_text", AsyncMock(return_value="sign in to your bank account"))
    monkeypatch.setattr(ml, "generate_embedding", AsyncMock(return_value=np.ones(384, dtype="float32")))
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _resilience_identity
    try:
        with TestClient(app_main.app) as client:
            t0 = time.monotonic()
            r = client.post("/classify", json={"url": "http://grey-zone.example/login", "method": "GET"})
            return r, time.monotonic() - t0
    finally:
        app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)


def _decision(r) -> tuple:
    body = r.json()
    return (r.status_code, *(body.get(k) for k in VERDICT_FIELDS))


async def _connect_outlives_pipeline() -> None:
    """Pre-fix lab1: the lazy connect (30 x 12 s) is still running when the pipeline is cut."""
    await asyncio.sleep(30)


async def _connect_raises() -> None:
    """Pre-fix with a connect that gave up inside the pipeline window."""
    raise RuntimeError("Failed to connect to Milvus on final attempt")


@pytest.mark.parametrize("fail_open", [False, True])
def test_milvus_only_not_installed_equals_pipeline_timeout_and_milvus_error(
    monkeypatch: pytest.MonkeyPatch, fail_open: bool
) -> None:
    heavy_in_decision = False  # Milvus-only path: Milvus is the only second opinion
    # Reference 1: what lab1 got before the fix (the connect outlives the pipeline timeout).
    profile_with_milvus(monkeypatch)
    with monkeypatch.context() as m:
        m.setattr(ml, "ensure_milvus", _connect_outlives_pipeline)
        before_timeout, took_timeout = _classify(m, fail_open=fail_open, heavy_in_decision=heavy_in_decision)
    assert before_timeout.json()["reason"] == "classify_pipeline_timeout"
    assert took_timeout >= PIPELINE_TIMEOUT

    # Reference 2: Milvus init failing inside the window (pre-fix: generic pipeline error).
    reset_milvus_state(monkeypatch)
    with monkeypatch.context() as m:
        m.setattr(ml, "ensure_milvus", _connect_raises)
        before_error, _ = _classify(m, fail_open=fail_open, heavy_in_decision=heavy_in_decision)
    assert before_error.json()["reason"] == "classify_pipeline_error"

    # After: the real code on a profile without Milvus (lab1 Community).
    reset_milvus_state(monkeypatch)
    profile_without_milvus(monkeypatch)
    after, took_after = _classify(monkeypatch, fail_open=fail_open, heavy_in_decision=heavy_in_decision)

    assert _decision(after) == _decision(before_timeout) == _decision(before_error)
    assert after.json()["verdict"] == ("allow" if fail_open else "block")
    assert after.json().get("cacheable") is False
    assert after.json()["reason"] == "milvus_unavailable"
    assert after.json().get("milvus_reason") == "not_installed"
    assert took_after < PIPELINE_TIMEOUT  # same answer, without waiting out the pipeline


@pytest.mark.parametrize("fail_open", [False, True])
def test_milvus_only_breaker_open_equals_pipeline_timeout(monkeypatch: pytest.MonkeyPatch, fail_open: bool) -> None:
    profile_with_milvus(monkeypatch)
    with monkeypatch.context() as m:
        m.setattr(ml, "ensure_milvus", _connect_outlives_pipeline)
        before, _ = _classify(m, fail_open=fail_open, heavy_in_decision=False)

    reset_milvus_state(monkeypatch)
    profile_with_milvus(monkeypatch)
    # Breaker open (a request already failed one short connect; cool-down running).
    monkeypatch.setattr(ml, "_milvus_open_until", time.monotonic() + 300.0, raising=False)
    monkeypatch.setattr(ml, "_milvus_last_error", "milvus:19530 unreachable", raising=False)
    after, took = _classify(monkeypatch, fail_open=fail_open, heavy_in_decision=False)

    assert _decision(after) == _decision(before)
    assert after.json()["reason"] == "milvus_unavailable"
    assert after.json().get("milvus_reason") == "breaker_open"
    assert took < PIPELINE_TIMEOUT


class _SearchFails:
    """A connected Milvus whose search errors: pre-fix ``milvus_search_async`` returns 0.0."""

    schema = None

    def search(self, **_k):
        raise RuntimeError("milvus search failed")


async def _connected() -> None:
    return None


# Edge in the grey band; (edge + heavy) / 2 >= 0.998 blocks, a low heavy score allows.
_EDGE_FP = 0.997
_HEAVY_CASES = [(1.0, "block"), (0.0, "allow")]
_MILVUS_DOWN = ["not_installed", "breaker_open"]


@pytest.mark.parametrize("fail_open", [False, True])
@pytest.mark.parametrize("heavy,expected", _HEAVY_CASES)
@pytest.mark.parametrize("milvus_state", _MILVUS_DOWN)
def test_full_parallel_heavy_still_decides_without_milvus(
    monkeypatch: pytest.MonkeyPatch, fail_open: bool, heavy: float, expected: str, milvus_state: str
) -> None:
    """Review P2: Milvus unavailable must not skip heavy (fail-open would allow what heavy blocks)."""
    from sidecar.app import jwt_tokens
    from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH

    monkeypatch.setattr(config_mod, "AI_ONLY_ACTION", "block")  # keep the literal heavy verdict
    # The block page carries a signed appeal token.
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(RSA_PRIVATE_KEY_PATH))
    jwt_tokens._load_jwt_private_key.cache_clear()

    # Reference: a working heavy and a Milvus that answers nothing (search error -> 0.0, pre-fix).
    profile_with_milvus(monkeypatch)
    with monkeypatch.context() as m:
        m.setattr(ml, "ensure_milvus", _connected)
        m.setattr(ml, "milvus_collection", _SearchFails())
        ref, _ = _classify(m, fail_open=fail_open, heavy_in_decision=True, edge=_EDGE_FP, heavy=heavy)
    assert ref.json()["verdict"] == expected

    reset_milvus_state(monkeypatch)
    if milvus_state == "not_installed":
        profile_without_milvus(monkeypatch)
    else:
        profile_with_milvus(monkeypatch)
        monkeypatch.setattr(ml, "_milvus_open_until", time.monotonic() + 300.0, raising=False)
    after, took = _classify(monkeypatch, fail_open=fail_open, heavy_in_decision=True, edge=_EDGE_FP, heavy=heavy)

    jwt_tokens._load_jwt_private_key.cache_clear()
    assert after.status_code == ref.status_code == 200
    # Same decision, score and reason: heavy decided, no Milvus boost (block pages carry a fresh token).
    assert _decision(after) == _decision(ref)
    assert after.json().get("reason") == ref.json().get("reason")
    assert after.json()["verdict"] == expected
    assert after.json().get("degraded") is not True
    assert took < PIPELINE_TIMEOUT


def test_empty_page_text_still_scores_without_milvus(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unchanged: no page text -> the edge score decides, Milvus is never consulted."""
    from sidecar.app import jwt_tokens
    from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH

    profile_without_milvus(monkeypatch)
    monkeypatch.setattr(config_mod, "AI_ONLY_ACTION", "warn")
    # The warn page carries a signed proceed token.
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(RSA_PRIVATE_KEY_PATH))
    jwt_tokens._load_jwt_private_key.cache_clear()
    with monkeypatch.context() as m:
        m.setattr(ml, "fetch_page_text", AsyncMock(return_value=""))
        _patch_resilience_lifespan(m)
        m.setattr(config_mod, "fail_open_on_degraded", lambda **_k: False)
        m.setattr(config_mod, "HEAVY_AI_IN_DECISION", True)
        m.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
        m.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
        m.setattr(classifier, "get_override", AsyncMock(return_value=None))
        m.setattr(classifier, "_redis_call", AsyncMock(return_value=None))
        m.setattr(classifier, "call_triton", AsyncMock(return_value=GREY_EDGE))
        app_main.app.dependency_overrides[auth_mod.get_current_identity] = _resilience_identity
        try:
            with TestClient(app_main.app) as client:
                r = client.post("/classify", json={"url": "http://grey-zone.example/empty", "method": "GET"})
        finally:
            app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)
    jwt_tokens._load_jwt_private_key.cache_clear()
    body = r.json()
    assert r.status_code == 200
    # Scored from the edge (0.995 is the RBI band; RBI is down in this test, so its own answer).
    assert body.get("score") == GREY_EDGE
    assert body.get("reason") not in ("milvus_unavailable", "classify_pipeline_timeout", "classify_pipeline_error")
