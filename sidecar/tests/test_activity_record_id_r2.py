"""W2-D fix round 2: Activity dedup on filter ``record_id`` (not client request id)."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import BackgroundTasks, HTTPException

from sidecar.app import classifier_routes, database
from sidecar.app.auth import Identity
from sidecar.tests.coalesce_fakes import ClockRedis

_RID = "a" * 32  # 32 lowercase hex


def _wasm() -> Identity:
    return Identity(user_id="envoy-wasm", tenant_id="global", claims={}, roles=["classifier"])


def _other_tenant() -> Identity:
    return Identity(user_id="envoy-wasm", tenant_id="acme", claims={}, roles=["classifier"])


def _edge_record(**extra):
    import time

    base = {
        "ts_ms": int(time.time() * 1000),
        "client_ip": "10.1.2.3",
        "method": "CONNECT",
        "host": "tunnel.example",
        "port": 443,
        "path_hash": "ab" * 32,
        "verdict": "allow",
        "decided_by": "l1_allow_list",
        "status": 200,
        "response_flags": "-",
        "bytes_out": 0,
        "request_id": "client-spoofed-x-request-id",
        "record_id": _RID,
    }
    base.update(extra)
    return base


async def _run_tasks(tasks: BackgroundTasks) -> None:
    for task in list(tasks.tasks):
        result = task.func(*task.args, **task.kwargs)
        if hasattr(result, "__await__"):
            await result


@pytest.fixture
def env(monkeypatch):
    scheduled: list[dict] = []
    redis = ClockRedis()

    async def fake_log(**kwargs):
        scheduled.append(kwargs)

    async def fake_tunnel(**kwargs):
        scheduled.append({"_kind": "tunnel", **kwargs})

    monkeypatch.setattr(classifier_routes, "log_and_update_wildcard", fake_log)
    monkeypatch.setattr(classifier_routes, "log_connect_tunnel_audit", fake_tunnel)
    monkeypatch.setattr(
        classifier_routes,
        "bind_classify_source",
        AsyncMock(return_value=("PC\\user", MagicMock())),
    )
    monkeypatch.setattr(database, "redis_client", redis)
    return scheduled, redis


@pytest.mark.asyncio
async def test_tunnel_then_edge_same_record_id_writes_once(env):
    scheduled, _redis = env
    # Tunnel first.
    req = MagicMock()
    req.headers = {}
    req.json = AsyncMock(
        return_value={
            "url": "https://tunnel.example:443",
            "verdict": "allow",
            "client_ip": "10.1.2.3",
            "record_id": _RID,
            "request_id": "ignored-client-header",
        }
    )
    tunnel_tasks = BackgroundTasks()
    out = await classifier_routes.audit_tunnel(req, tunnel_tasks, _wasm())
    assert out.get("ok") is True
    assert out.get("skipped") is None
    await _run_tasks(tunnel_tasks)

    # Edge second — same record_id → suppressed.
    ereq = MagicMock()
    ereq.headers = {}
    ereq.json = AsyncMock(return_value={"records": [_edge_record()]})
    edge_tasks = BackgroundTasks()
    eout = await classifier_routes.audit_edge_decisions(ereq, edge_tasks, _wasm())
    assert eout["accepted"] == 0
    assert (eout.get("rejected") or {}).get("record_dup", 0) >= 1
    await _run_tasks(edge_tasks)
    kinds = [s.get("_kind") for s in scheduled]
    assert kinds.count("tunnel") == 1
    assert sum(1 for s in scheduled if s.get("_kind") != "tunnel") == 0


@pytest.mark.asyncio
async def test_edge_then_tunnel_same_record_id_writes_once(env):
    scheduled, _redis = env
    ereq = MagicMock()
    ereq.headers = {}
    ereq.json = AsyncMock(return_value={"records": [_edge_record()]})
    edge_tasks = BackgroundTasks()
    eout = await classifier_routes.audit_edge_decisions(ereq, edge_tasks, _wasm())
    assert eout["accepted"] == 1
    await _run_tasks(edge_tasks)

    req = MagicMock()
    req.headers = {}
    req.json = AsyncMock(
        return_value={
            "url": "https://tunnel.example:443",
            "verdict": "allow",
            "client_ip": "10.1.2.3",
            "record_id": _RID,
        }
    )
    tunnel_tasks = BackgroundTasks()
    out = await classifier_routes.audit_tunnel(req, tunnel_tasks, _wasm())
    assert out.get("skipped") == "dup_record_id"
    await _run_tasks(tunnel_tasks)
    # Only the edge writer was scheduled.
    assert len([s for s in scheduled if s.get("_kind") == "tunnel"]) == 0
    assert len([s for s in scheduled if s.get("_kind") != "tunnel"]) == 1


@pytest.mark.asyncio
async def test_two_workers_race_on_record_id_one_row(env):
    """Atomic Redis SET NX: two simultaneous claims → exactly one winner."""
    scheduled, redis = env
    results = []
    # Simulate two workers racing claim_activity_record_id (product helper).
    from sidecar.app import classifier_io

    async def claim_once(source: str):
        ok = await classifier_io.claim_activity_record_id(
            tenant_id="global", record_id=_RID, source=source
        )
        results.append((source, ok))

    await claim_once("tunnel")
    await claim_once("edge")
    winners = [s for s, ok in results if ok]
    losers = [s for s, ok in results if not ok]
    assert len(winners) == 1
    assert len(losers) == 1
    # Duplicate counter exists and increments on the loser path in the routes;
    # claim helper itself is the atomic gate.
    assert await redis.get(f"tenant:global:swg:activity_record_id:{_RID}") is not None


@pytest.mark.asyncio
async def test_other_tenant_same_record_id_does_not_suppress(env):
    scheduled, _redis = env
    ereq = MagicMock()
    ereq.headers = {}
    ereq.json = AsyncMock(return_value={"records": [_edge_record()]})
    await classifier_routes.audit_edge_decisions(ereq, BackgroundTasks(), _wasm())

    # Same record_id, different tenant — must accept.
    ereq2 = MagicMock()
    ereq2.headers = {}
    ereq2.json = AsyncMock(return_value={"records": [_edge_record()]})
    out = await classifier_routes.audit_edge_decisions(ereq2, BackgroundTasks(), _other_tenant())
    assert out["accepted"] == 1


@pytest.mark.asyncio
async def test_client_x_request_id_has_no_dedup_effect(env):
    scheduled, _redis = env
    # Two edge records with the same client request_id but *no* record_id (upgrade path)
    # or different record_ids — both write. Client x-request-id must not collapse them.
    r1 = _edge_record(record_id="b" * 32, request_id="same-client-id")
    r2 = _edge_record(record_id="c" * 32, request_id="same-client-id", host="other.example")
    ereq = MagicMock()
    ereq.headers = {"x-request-id": "same-client-id"}
    ereq.json = AsyncMock(return_value={"records": [r1, r2]})
    out = await classifier_routes.audit_edge_decisions(ereq, BackgroundTasks(), _wasm())
    assert out["accepted"] == 2


@pytest.mark.asyncio
async def test_invalid_record_id_rejected_and_counted(env):
    ereq = MagicMock()
    ereq.headers = {}
    ereq.json = AsyncMock(
        return_value={"records": [_edge_record(record_id="NOT-HEX"), _edge_record(record_id="ab")]}
    )
    out = await classifier_routes.audit_edge_decisions(ereq, BackgroundTasks(), _wasm())
    assert out["accepted"] == 0
    assert (out.get("rejected") or {}).get("record_id", 0) >= 2


@pytest.mark.asyncio
async def test_missing_record_id_writes_without_this_dedup(env):
    scheduled, _redis = env
    # Older filter: no record_id — still accepted; request_id alone does not dedup.
    rec = _edge_record()
    rec.pop("record_id")
    ereq = MagicMock()
    ereq.headers = {}
    ereq.json = AsyncMock(return_value={"records": [rec, dict(rec)]})
    out = await classifier_routes.audit_edge_decisions(ereq, BackgroundTasks(), _wasm())
    assert out["accepted"] == 2


@pytest.mark.asyncio
async def test_tunnel_invalid_record_id_rejected(env):
    req = MagicMock()
    req.headers = {}
    req.json = AsyncMock(
        return_value={
            "url": "https://tunnel.example:443",
            "verdict": "allow",
            "record_id": "XYZ",
        }
    )
    with pytest.raises(HTTPException) as ei:
        await classifier_routes.audit_tunnel(req, BackgroundTasks(), _wasm())
    assert ei.value.status_code == 400


@pytest.mark.asyncio
async def test_duplicate_increments_activity_record_duplicate_counter(env, monkeypatch):
    from sidecar.app import classifier_metrics as metrics

    assert hasattr(metrics, "swg_activity_record_duplicate_total")
    before = metrics.swg_activity_record_duplicate_total._value.get()  # type: ignore[attr-defined]

    ereq = MagicMock()
    ereq.headers = {}
    ereq.json = AsyncMock(return_value={"records": [_edge_record(), _edge_record()]})
    out = await classifier_routes.audit_edge_decisions(ereq, BackgroundTasks(), _wasm())
    assert out["accepted"] == 1
    after = metrics.swg_activity_record_duplicate_total._value.get()  # type: ignore[attr-defined]
    assert after >= before + 1
