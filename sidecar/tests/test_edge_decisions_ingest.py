"""W2-D / W2-B2 contract: POST /audit/edge-decisions schema and auth."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import BackgroundTasks, HTTPException

from sidecar.app import classifier_routes
from sidecar.app.auth import Identity


def _identity() -> Identity:
    return Identity(user_id="envoy-wasm", tenant_id="global", claims={}, roles=["classifier"])


async def _run_tasks(tasks: BackgroundTasks) -> None:
    for task in list(tasks.tasks):
        fn = task.func
        args = task.args
        kwargs = task.kwargs
        result = fn(*args, **kwargs)
        if hasattr(result, "__await__"):
            await result


@pytest.mark.asyncio
async def test_edge_decisions_accepts_batch_and_schedules_writer(monkeypatch):
    scheduled = []

    async def fake_log(**kwargs):
        scheduled.append(kwargs)

    monkeypatch.setattr(classifier_routes, "log_and_update_wildcard", fake_log)
    monkeypatch.setattr(
        classifier_routes,
        "bind_classify_source",
        AsyncMock(return_value=("PC\\user", MagicMock())),
    )

    body = {
        "records": [
            {
                "ts_ms": 1,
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
        ]
    }
    req = MagicMock()
    req.headers = {}
    req.json = AsyncMock(return_value=body)
    tasks = BackgroundTasks()
    out = await classifier_routes.audit_edge_decisions(req, tasks, _identity())
    assert out["ok"] is True
    assert out["accepted"] == 1
    await _run_tasks(tasks)
    # W2-PF25 / N16: intake maps legacy aliases to the Activity plan word before the writer.
    assert scheduled[0]["decided_by"] == "block_list"
    assert scheduled[0]["verdict"] == "block"
    assert scheduled[0]["path_hash"] == "ab" * 32


@pytest.mark.asyncio
async def test_edge_decisions_rejects_oversized_batch():
    req = MagicMock()
    req.headers = {}
    req.json = AsyncMock(return_value={"records": [{}] * 101})
    with pytest.raises(HTTPException) as ei:
        await classifier_routes.audit_edge_decisions(req, BackgroundTasks(), _identity())
    assert ei.value.status_code == 400


@pytest.mark.asyncio
async def test_edge_decisions_marks_gateway_guard_503(monkeypatch):
    scheduled = []

    async def fake_log(**kwargs):
        scheduled.append(kwargs)

    monkeypatch.setattr(classifier_routes, "log_and_update_wildcard", fake_log)
    monkeypatch.setattr(
        classifier_routes,
        "bind_classify_source",
        AsyncMock(return_value=("u", MagicMock())),
    )
    req = MagicMock()
    req.headers = {}
    req.json = AsyncMock(
        return_value=[
            {
                "host": "ok.example",
                "verdict": "allow",
                "decided_by": "l1_allow_list",
                "status": 503,
                "client_ip": "10.0.0.1",
                "path_hash": "cd" * 32,
                "method": "GET",
                "request_id": "g503",
                "response_flags": "-",
            }
        ]
    )
    tasks = BackgroundTasks()
    await classifier_routes.audit_edge_decisions(req, tasks, _identity())
    await _run_tasks(tasks)
    assert scheduled[0]["verdict"] == "block"
    assert "503" in (scheduled[0]["reason"] or "")
