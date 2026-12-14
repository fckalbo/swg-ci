"""Settle attaches MinIO evidence_uri for alert/block/justify when configured."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app.dlp import verdict as verdict_mod


@pytest.mark.asyncio
async def test_settle_skips_evidence_when_disabled(monkeypatch):
    monkeypatch.delenv("DLP_EVIDENCE_MINIO_ENDPOINT", raising=False)
    put = AsyncMock(return_value="s3://should-not-call")
    monkeypatch.setattr(verdict_mod, "put_evidence_blob", put)
    coll = MagicMock()
    coll.insert_one = AsyncMock()
    monkeypatch.setattr(verdict_mod.database, "dlp_events_collection", coll)

    await verdict_mod.settle_dlp_event(
        correlation_id="c-allow",
        tenant_id="t1",
        lic_id="lic",
        user_id="u1",
        channel="web",
        verdict="ALLOW",
        risk_action="log",
        scan_path="tap",
    )
    put.assert_not_awaited()
    doc = coll.insert_one.await_args.args[0]
    assert "evidence_uri" not in doc


@pytest.mark.asyncio
async def test_settle_writes_evidence_uri_on_alert(monkeypatch):
    put = AsyncMock(return_value="s3://swg-dlp-evidence/t1/c-alert")
    monkeypatch.setattr(verdict_mod, "put_evidence_blob", put)
    coll = MagicMock()
    coll.insert_one = AsyncMock()
    monkeypatch.setattr(verdict_mod.database, "dlp_events_collection", coll)

    await verdict_mod.settle_dlp_event(
        correlation_id="c-alert",
        tenant_id="t1",
        lic_id="lic",
        user_id="u1",
        channel="web",
        verdict="BLOCK",
        risk_action="alert",
        scan_path="tap_stream",
        masked_samples=["4111****"],
        file_hash="abc",
    )
    put.assert_awaited_once()
    kwargs = put.await_args.kwargs
    assert kwargs["tenant_id"] == "t1"
    assert kwargs["correlation_id"] == "c-alert"
    assert kwargs["content_type"] == "application/json"
    assert b"masked_samples" in kwargs["payload"]
    assert b"4111" in kwargs["payload"]
    doc = coll.insert_one.await_args.args[0]
    assert doc["evidence_uri"] == "s3://swg-dlp-evidence/t1/c-alert"


def test_settle_evidence_async_bridge():
    # Ensure pytest-asyncio path is importable without hanging the suite.
    assert asyncio.iscoroutinefunction(verdict_mod.settle_dlp_event)
