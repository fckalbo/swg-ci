"""W2-D fix round 3: same record_id with conflicting verdict/decided_by is warned + counted."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import BackgroundTasks

from sidecar.app import classifier_metrics as metrics
from sidecar.app import classifier_routes, database
from sidecar.app.auth import Identity
from sidecar.tests.coalesce_fakes import ClockRedis

_RID = "d" * 32


def _wasm() -> Identity:
    return Identity(user_id="envoy-wasm", tenant_id="global", claims={}, roles=["classifier"])


def _edge(**extra):
    import time

    base = {
        "ts_ms": int(time.time() * 1000),
        "client_ip": "10.1.2.3",
        "method": "GET",
        "host": "conflict.example",
        "port": 443,
        "path_hash": "ab" * 32,
        "verdict": "block",
        "decided_by": "l1_block_list",
        "status": 403,
        "response_flags": "-",
        "bytes_out": 0,
        "record_id": _RID,
    }
    base.update(extra)
    return base


@pytest.fixture
def env(monkeypatch):
    redis = ClockRedis()
    monkeypatch.setattr(database, "redis_client", redis)
    monkeypatch.setattr(classifier_routes, "log_and_update_wildcard", AsyncMock())
    monkeypatch.setattr(
        classifier_routes,
        "bind_classify_source",
        AsyncMock(return_value=("PC\\user", MagicMock())),
    )
    return redis


@pytest.mark.asyncio
async def test_conflicting_record_id_logs_and_counts_separately(env, monkeypatch, caplog):
    assert hasattr(metrics, "swg_activity_record_conflict_total")
    before_dup = metrics.swg_activity_record_duplicate_total._value.get()  # type: ignore[attr-defined]
    before_conflict = metrics.swg_activity_record_conflict_total._value.get()  # type: ignore[attr-defined]

    req = MagicMock()
    req.headers = {}
    req.json = AsyncMock(return_value={"records": [_edge(verdict="block", decided_by="l1_block_list")]})
    out1 = await classifier_routes.audit_edge_decisions(req, BackgroundTasks(), _wasm())
    assert out1["accepted"] == 1

    req2 = MagicMock()
    req2.headers = {}
    req2.json = AsyncMock(return_value={"records": [_edge(verdict="allow", decided_by="l1_allow_list")]})
    with caplog.at_level("WARNING"):
        out2 = await classifier_routes.audit_edge_decisions(req2, BackgroundTasks(), _wasm())
    assert out2["accepted"] == 0
    assert (out2.get("rejected") or {}).get("record_dup", 0) >= 1

    after_dup = metrics.swg_activity_record_duplicate_total._value.get()  # type: ignore[attr-defined]
    after_conflict = metrics.swg_activity_record_conflict_total._value.get()  # type: ignore[attr-defined]
    assert after_dup >= before_dup + 1
    assert after_conflict >= before_conflict + 1
    joined = " ".join(r.message for r in caplog.records)
    assert "block" in joined and "allow" in joined
