"""W2-D fix round 1: DLP settle raises after bounded retries; lost counter exposed."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from pymongo.errors import DuplicateKeyError

from sidecar.app.dlp import verdict as verdict_mod


@pytest.mark.asyncio
async def test_settle_raises_after_five_failed_inserts(monkeypatch):
    class _AlwaysDup:
        async def insert_one(self, doc):
            raise DuplicateKeyError("dup")

    monkeypatch.setattr(verdict_mod.database, "dlp_events_collection", _AlwaysDup())
    monkeypatch.setattr(verdict_mod, "put_evidence_blob", AsyncMock(return_value=None))

    before = None
    try:
        from sidecar.app import classifier_metrics as metrics

        if hasattr(metrics, "swg_dlp_events_lost_total"):
            before = metrics.swg_dlp_events_lost_total._value.get()  # type: ignore[attr-defined]
    except Exception:
        before = None

    with pytest.raises(Exception):
        await verdict_mod.settle_dlp_event(
            correlation_id="tap-lost",
            tenant_id="global",
            lic_id="open-core",
            user_id="PC\\alice",
            channel="web",
            verdict="BLOCK",
        )

    # Lost counter is exposed with the other metrics.
    from sidecar.app import classifier_metrics as metrics

    assert hasattr(metrics, "swg_dlp_events_lost_total")
    after = metrics.swg_dlp_events_lost_total._value.get()  # type: ignore[attr-defined]
    if before is not None:
        assert after >= before + 1
    else:
        assert after >= 1
