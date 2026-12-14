"""W2-D fix round 1: validate edge-decision batches; reject bad records; tunnel dedup."""

from __future__ import annotations

import time
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import BackgroundTasks, HTTPException

from sidecar.app import classifier_routes, database
from sidecar.app.auth import Identity
from sidecar.tests.coalesce_fakes import ClockRedis


def _identity() -> Identity:
    return Identity(user_id="envoy-wasm", tenant_id="global", claims={}, roles=["classifier"])


def _good(**extra):
    now_ms = int(time.time() * 1000)
    base = {
        "ts_ms": now_ms,
        "client_ip": "10.1.2.3",
        "method": "GET",
        "host": "evil.example",
        "port": 443,
        "path_hash": "ab" * 32,
        "verdict": "block",
        "decided_by": "l1_block_list",
        "status": 403,
        "response_flags": "-",
        "bytes_out": 0,
        "request_id": "r1",
    }
    base.update(extra)
    return base


async def _run_tasks(tasks: BackgroundTasks) -> None:
    for task in list(tasks.tasks):
        result = task.func(*task.args, **task.kwargs)
        if hasattr(result, "__await__"):
            await result


@pytest.fixture
def edge_env(monkeypatch):
    scheduled = []

    async def fake_log(**kwargs):
        scheduled.append(kwargs)

    monkeypatch.setattr(classifier_routes, "log_and_update_wildcard", fake_log)
    monkeypatch.setattr(
        classifier_routes,
        "bind_classify_source",
        AsyncMock(return_value=("PC\\user", MagicMock())),
    )
    redis = ClockRedis()
    monkeypatch.setattr(database, "redis_client", redis)
    return scheduled, redis


@pytest.mark.asyncio
async def test_rejects_oversize_body(monkeypatch, edge_env):
    req = MagicMock()
    req.headers = {"content-length": str(300_000)}
    req.json = AsyncMock(return_value={"records": [_good()]})
    with pytest.raises(HTTPException) as ei:
        await classifier_routes.audit_edge_decisions(req, BackgroundTasks(), _identity())
    assert ei.value.status_code == 413 or ei.value.status_code == 400


@pytest.mark.asyncio
async def test_rejects_host_longer_than_253_plus_digest_marker(edge_env):
    # Filter: host ≤253 plus digest marker (~# + 16 hex).
    too_long = "a" * 300
    req = MagicMock()
    req.headers = {}
    req.json = AsyncMock(return_value={"records": [_good(host=too_long)]})
    tasks = BackgroundTasks()
    out = await classifier_routes.audit_edge_decisions(req, tasks, _identity())
    assert out["accepted"] == 0
    assert out.get("rejected", {}).get("host_too_long", 0) >= 1


@pytest.mark.asyncio
async def test_path_hash_must_be_64_hex_and_is_stored(edge_env):
    scheduled, _redis = edge_env
    req = MagicMock()
    req.headers = {}
    req.json = AsyncMock(return_value={"records": [_good(path_hash="not-hex")]})
    out = await classifier_routes.audit_edge_decisions(req, BackgroundTasks(), _identity())
    assert out["accepted"] == 0
    assert out.get("rejected", {}).get("path_hash", 0) >= 1

    good_hash = "ab" * 32
    req.json = AsyncMock(return_value={"records": [_good(path_hash=good_hash)]})
    tasks = BackgroundTasks()
    out = await classifier_routes.audit_edge_decisions(req, tasks, _identity())
    assert out["accepted"] == 1
    await _run_tasks(tasks)
    assert scheduled[-1].get("path_hash") == good_hash


@pytest.mark.asyncio
async def test_strict_verdict_and_decided_by_enums(edge_env):
    req = MagicMock()
    req.headers = {}
    req.json = AsyncMock(
        return_value={
            "records": [
                _good(verdict="maybe", decided_by="l1_block_list"),
                _good(verdict="block", decided_by="made_up"),
                _good(verdict="block", decided_by="l1_block_list"),
            ]
        }
    )
    out = await classifier_routes.audit_edge_decisions(req, BackgroundTasks(), _identity())
    assert out["accepted"] == 1
    rejected = out.get("rejected") or {}
    assert rejected.get("verdict", 0) + rejected.get("decided_by", 0) >= 2


@pytest.mark.asyncio
async def test_ts_ms_skew_uses_sidecar_time_and_marks(edge_env):
    scheduled, _redis = edge_env
    old_ms = int(time.time() * 1000) - (10 * 60 * 1000)  # 10 minutes ago
    req = MagicMock()
    req.headers = {}
    req.json = AsyncMock(return_value={"records": [_good(ts_ms=old_ms)]})
    tasks = BackgroundTasks()
    out = await classifier_routes.audit_edge_decisions(req, tasks, _identity())
    assert out["accepted"] == 1
    await _run_tasks(tasks)
    assert scheduled[-1].get("ts_skewed") is True


@pytest.mark.asyncio
async def test_one_bad_record_does_not_reject_batch(edge_env):
    scheduled, _redis = edge_env
    req = MagicMock()
    req.headers = {}
    req.json = AsyncMock(
        return_value={
            "records": [
                _good(host=""),  # bad
                _good(host="ok.example", request_id="r-ok"),
            ]
        }
    )
    tasks = BackgroundTasks()
    out = await classifier_routes.audit_edge_decisions(req, tasks, _identity())
    assert out["accepted"] == 1
    assert sum((out.get("rejected") or {}).values()) >= 1
    await _run_tasks(tasks)
    assert len(scheduled) == 1


@pytest.mark.asyncio
async def test_request_id_alone_does_not_dedupe_against_tunnel(edge_env):
    """Round 2: client/filter request_id must not collapse rows (use record_id instead)."""
    scheduled, redis = edge_env
    # A prior claim under the old request_id key must not suppress an edge row.
    await redis.set("tenant:global:swg:audit_req_id:tunnel-dup", "tunnel", nx=True, ex=120)
    req = MagicMock()
    req.headers = {}
    # No record_id → older-filter path; request_id must not dedupe.
    body = _good(request_id="tunnel-dup")
    body.pop("record_id", None)
    req.json = AsyncMock(return_value={"records": [body]})
    out = await classifier_routes.audit_edge_decisions(req, BackgroundTasks(), _identity())
    assert out["accepted"] == 1


@pytest.mark.asyncio
async def test_user_and_tenant_never_taken_from_body(monkeypatch, edge_env):
    calls: list[dict] = []

    async def capture_bind(**kwargs):
        calls.append(kwargs)
        return ("PC\\resolved", MagicMock())

    monkeypatch.setattr(classifier_routes, "bind_classify_source", capture_bind)
    monkeypatch.setattr(classifier_routes, "log_and_update_wildcard", AsyncMock())
    req = MagicMock()
    req.headers = {}
    req.json = AsyncMock(
        return_value={
            "records": [
                _good(user_id="forged-user", tenant_id="forged-tenant", client_ip="10.9.9.9")
            ]
        }
    )
    await classifier_routes.audit_edge_decisions(req, BackgroundTasks(), _identity())
    assert calls
    call = calls[0]
    assert call.get("jwt_sub") != "forged-user"
    # Tenant comes from the filter identity, not the record body.
    assert call.get("tenant_id") == "global"
    assert call.get("client_ip") == "10.9.9.9"  # address from filter body only
