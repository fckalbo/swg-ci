"""Tests for cross-worker classify coalescing helpers."""

from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException
from fastapi.responses import JSONResponse

from sidecar.app import classify_inflight, config


@pytest.fixture(autouse=True)
def _reset_inflight():
    classify_inflight._inflight.clear()
    yield
    classify_inflight._inflight.clear()


def test_classify_dedup_key_includes_ja3_prefix():
    k = classify_inflight.classify_dedup_key(
        tenant_id="global",
        url="https://Example.com/path",
        method="get",
        channel="web",
        ja3_hash="ABCDEF0123456789EXTRA",
    )
    assert k == "global:example.com:GET:web:abcdef0123456789"


def test_encode_decode_json_response():
    resp = JSONResponse(content={"verdict": "allow", "score": 0.1}, headers={"X-Policy-Hit-Type": "ml_path"})
    payload = classify_inflight.encode_classify_result(resp)
    assert payload["error"] is False
    assert payload["body"]["verdict"] == "allow"
    assert payload["hit_type"] == "ml_path"

    out = classify_inflight.materialize_classify_result(
        payload,
        lambda c: JSONResponse(content=c["body"], headers={"X-Policy-Hit-Type": c["hit_type"]}),
    )
    assert json.loads(bytes(out.body).decode())["verdict"] == "allow"



async def _cb_call(f, *a, **k):
    return await f(*a, **k)

@pytest.mark.asyncio
async def test_coalesce_classify_local_dedup(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config, "CLASSIFY_REDIS_COALESCE", False)
    calls = {"n": 0}

    async def fn():
        calls["n"] += 1
        await asyncio.sleep(0.05)
        return {"verdict": "allow"}

    async def run_one():
        return await classify_inflight.coalesce_classify("k1", fn)

    results = await asyncio.gather(run_one(), run_one(), run_one())
    assert calls["n"] == 1
    assert all(r == {"verdict": "allow"} for r in results)


@pytest.mark.asyncio
async def test_coalesce_classify_redis_waiter(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config, "CLASSIFY_REDIS_COALESCE", True)
    monkeypatch.setattr(config, "CLASSIFY_COALESCE_WAIT_TIMEOUT_SECONDS", 0.5)
    monkeypatch.setattr(config, "CLASSIFY_COALESCE_POLL_INTERVAL_SECONDS", 0.01)

    r = MagicMock()
    inflight_seen = {"leader": False}

    async def fake_set(key, val, nx=False, ex=None):
        if "inflight:" in key and nx:
            if inflight_seen["leader"]:
                return False
            inflight_seen["leader"] = True
            return True
        if "result:" in key:
            return True
        return True

    cached = json.dumps(
        classify_inflight.encode_classify_result({"verdict": "allow", "score": 0.0}),
        separators=(",", ":"),
    )
    get_calls = {"n": 0}

    async def fake_get(key):
        get_calls["n"] += 1
        if "result:" in key and get_calls["n"] >= 2:
            return cached
        return None

    async def fake_delete(key):
        return 1

    r.set = AsyncMock(side_effect=fake_set)
    r.get = AsyncMock(side_effect=fake_get)
    r.delete = AsyncMock(side_effect=fake_delete)
    monkeypatch.setattr(classify_inflight.database, "redis_client", r)
    monkeypatch.setattr(classify_inflight.circuit_breaker, "call", AsyncMock(side_effect=_cb_call))

    calls = {"n": 0}

    async def fn():
        calls["n"] += 1
        await asyncio.sleep(0.2)
        return {"verdict": "allow", "score": 1.0}

    def materialize(c):
        return c["body"]

    leader = asyncio.create_task(classify_inflight.coalesce_classify("tenant:host:GET:web", fn, materialize=materialize))
    await asyncio.sleep(0.02)
    waiter = await classify_inflight.coalesce_classify(
        "tenant:host:GET:web",
        fn,
        materialize=materialize,
    )
    leader_result = await leader
    assert waiter["verdict"] == "allow"
    assert leader_result["score"] == 1.0
    assert calls["n"] == 1


@pytest.mark.asyncio
async def test_coalesce_classify_redis_cache_hit_skips_fn(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config, "CLASSIFY_REDIS_COALESCE", True)
    cached = json.dumps(
        {**classify_inflight.encode_classify_result({"verdict": "allow", "score": 0.42}), "gen": 0},
        separators=(",", ":"),
    )
    r = MagicMock()
    r.get = AsyncMock(return_value=cached)
    r.mget = AsyncMock(return_value=[cached, None])  # W2-C: result + policy generation (never bumped = 0)
    r.expire = AsyncMock(return_value=True)
    r.set = AsyncMock(return_value=True)
    r.delete = AsyncMock(return_value=1)
    monkeypatch.setattr(classify_inflight.database, "redis_client", r)
    monkeypatch.setattr(classify_inflight.circuit_breaker, "call", AsyncMock(side_effect=_cb_call))

    calls = {"n": 0}

    async def fn():
        calls["n"] += 1
        return {"verdict": "block"}

    result = await classify_inflight.coalesce_classify(
        "tenant:host:GET:web",
        fn,
        materialize=lambda c: c["body"],
    )
    assert result["verdict"] == "allow"
    assert result["score"] == 0.42
    assert calls["n"] == 0
    r.set.assert_not_called()


@pytest.mark.asyncio
async def test_materialize_http_exception_from_cache():
    payload = classify_inflight.encode_classify_result(HTTPException(status_code=429, detail="rate limited"))
    with pytest.raises(HTTPException) as exc:
        classify_inflight.materialize_classify_result(payload, lambda c: c)
    assert exc.value.status_code == 429


def test_classify_result_json_single_encode(monkeypatch):
    import json as json_mod
    from sidecar.app import classify_inflight as ci

    calls = {"n": 0}
    real = json_mod.dumps

    def spy(*a, **k):
        calls["n"] += 1
        return real(*a, **k)

    monkeypatch.setattr(ci.json, "dumps", spy)
    out = ci.classify_result_json({"verdict": "allow", "score": 0.1})
    assert '"verdict"' in out
    assert calls["n"] == 1
