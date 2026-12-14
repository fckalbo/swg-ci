"""F-007: a degraded classify answer is for this request only.

It carries ``cacheable: false`` (the Wasm L2 cache honours it) and ``degraded: true``, and the classify
coalescer never stores it in Redis, so a short failure never becomes a cached block.
"""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from sidecar.app import classifier_io, classify_inflight
from sidecar.tests.coalesce_fakes import body_of, clock_redis, result_key, stored_payload  # noqa: F401

KEY = "global:example.com:GET:web"


@pytest.mark.parametrize("fail_open", [True, False])
def test_degraded_body_is_marked_not_cacheable(fail_open: bool) -> None:
    resp = classifier_io._degraded_classify_response(
        "triton_timeout", fail_open=fail_open, extra={"triton_timeout": True}, degraded_header="triton_timeout"
    )
    body = body_of(resp)
    assert body["verdict"] == ("allow" if fail_open else "block")
    assert body["cacheable"] is False
    assert body["degraded"] is True
    assert body["triton_timeout"] is True
    assert resp.headers["x-swg-degraded"] == "triton_timeout"


@pytest.mark.parametrize("fail_open", [True, False])
def test_redis_circuit_open_body_is_marked_not_cacheable(fail_open: bool) -> None:
    body = body_of(classifier_io._redis_circuit_open_response(fail_open=fail_open))
    assert body["reason"] == "redis_open"
    assert body["cacheable"] is False
    assert body["degraded"] is True


def test_extra_fields_cannot_make_a_degraded_body_cacheable() -> None:
    body = body_of(classifier_io._degraded_classify_response("x", fail_open=False, extra={"cacheable": True}))
    assert body["cacheable"] is False


@pytest.mark.asyncio
async def test_tenant_degraded_body_is_marked_not_cacheable(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.policy import tenant_config

    monkeypatch.setattr(tenant_config, "get_tenant_fail_open", AsyncMock(return_value=False))
    resp = await classifier_io._degraded_classify_response_for_tenant(
        "redis_degraded_blocklist", "t-acme", degraded_header="redis_degraded_blocklist"
    )
    body = body_of(resp)
    assert body["verdict"] == "block" and body["cacheable"] is False and body["degraded"] is True


@pytest.mark.parametrize(
    "make",
    [
        lambda: classifier_io._degraded_classify_response("classify_pipeline_timeout", fail_open=False),
        lambda: classifier_io._degraded_classify_response("triton_unavailable", fail_open=True),
        lambda: classifier_io._redis_circuit_open_response(fail_open=False),
    ],
    ids=["fail-closed block", "fail-open allow", "redis circuit open"],
)
@pytest.mark.asyncio
async def test_redis_result_cache_does_not_store_a_degraded_result(clock_redis, make) -> None:  # noqa: F811
    degraded = make()

    async def fn():
        return degraded

    result = await classify_inflight.coalesce_classify(KEY, fn, materialize=lambda c: c["body"])

    assert result is degraded  # the leader still gets its own answer
    assert stored_payload(clock_redis, KEY) is None
    assert result_key(KEY) not in clock_redis.writes


@pytest.mark.asyncio
async def test_degraded_leader_answers_its_in_flight_waiters_once_and_keeps_nothing(clock_redis) -> None:  # noqa: F811
    """Review P3-1: ten requests behind a hung AI engine cost one classification, not ten.

    The waiters already in flight get the leader's degraded answer (it carries nothing personal and
    says ``cacheable: false``); it is not published, and the next request after the batch classifies
    again.
    """
    import asyncio

    calls = {"n": 0}

    async def hung_engine():
        calls["n"] += 1
        await asyncio.sleep(0.05)
        return classifier_io._degraded_classify_response(
            "triton_timeout", fail_open=False, extra={"triton_timeout": True}, degraded_header="triton_timeout"
        )

    async def one():
        return await classify_inflight.coalesce_classify(KEY, hung_engine, materialize=lambda c: c["body"])

    results = await asyncio.gather(*(one() for _ in range(10)))

    assert calls["n"] == 1
    for r in results:
        assert body_of(r)["verdict"] == "block" and body_of(r)["cacheable"] is False
        assert r.headers["x-swg-degraded"] == "triton_timeout"
    assert stored_payload(clock_redis, KEY) is None

    await one()
    assert calls["n"] == 2  # nothing kept after the batch
