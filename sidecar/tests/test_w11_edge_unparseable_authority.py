"""W11 round 2 (FINDING W11-EDGE-AUTHORITY-LEAK, CTO ruling W11 HEADS): POST /audit/edge-decisions takes the edge
record the filter queues for a refused authority it cannot parse: the fixed placeholder host and the parse-error class
in ``response_flags``. The record is the contract fixture ``tests/contracts/edge_unparseable_authority.json``, which
``my-wasm-filter/src/edge_authority_tests.rs`` checks against the record the filter really queues.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import BackgroundTasks

from sidecar.app import classifier_routes
from sidecar.app.auth import Identity

FIXTURE = Path(__file__).resolve().parents[2] / "tests" / "contracts" / "edge_unparseable_authority.json"


def _contract() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _identity() -> Identity:
    return Identity(user_id="envoy-wasm", tenant_id="global", claims={}, roles=["classifier"])


async def _ingest(monkeypatch: pytest.MonkeyPatch, records: list[dict]) -> tuple[dict, list[dict]]:
    written: list[dict] = []

    async def fake_log(**kwargs):
        written.append(kwargs)

    monkeypatch.setattr(classifier_routes, "log_and_update_wildcard", fake_log)
    monkeypatch.setattr(
        classifier_routes, "bind_classify_source", AsyncMock(return_value=("anonymous", MagicMock()))
    )
    req = MagicMock()
    req.headers = {}
    req.json = AsyncMock(return_value={"records": records})
    tasks = BackgroundTasks()
    out = await classifier_routes.audit_edge_decisions(req, tasks, _identity())
    for task in list(tasks.tasks):
        result = task.func(*task.args, **task.kwargs)
        if hasattr(result, "__await__"):
            await result
    return out, written


@pytest.mark.asyncio
async def test_the_placeholder_record_is_accepted_with_its_class(monkeypatch: pytest.MonkeyPatch) -> None:
    c = _contract()
    rec = c["connect_record"]
    assert rec["host"] == c["placeholder_host"]
    assert rec["response_flags"] == f"{c['class_flag']}=percent"
    out, written = await _ingest(monkeypatch, [rec])
    assert out == {"ok": True, "accepted": 1, "rejected": {}}, out
    assert len(written) == 1
    row = written[0]
    assert row["url"] == c["activity_url"]
    assert row["response_flags"] == rec["response_flags"]
    assert row["verdict"] == "block"
    assert row["decided_by"] == "port_refused"


@pytest.mark.asyncio
async def test_every_class_fits_the_response_flags_field(monkeypatch: pytest.MonkeyPatch) -> None:
    c = _contract()
    records = []
    for cls in c["classes"]:
        flags = f"{c['class_flag']}={cls}"
        # The filter puts the class first, then Envoy's own flags; the ingest takes up to 64 characters.
        assert len(flags) <= classifier_routes._EDGE_META_MAX, flags
        records.append({**c["connect_record"], "response_flags": flags})
    out, written = await _ingest(monkeypatch, records)
    assert out["accepted"] == len(c["classes"]), out
    assert [w["response_flags"] for w in written] == [f"{c['class_flag']}={cls}" for cls in c["classes"]]
    assert {w["url"] for w in written} == {c["activity_url"]}
