"""W3-C2 F-095: hours=0 means since-install / lifetime verdict totals (window charts stay scoped)."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import database as database_mod
from sidecar.app import metrics_api as metrics_mod
from sidecar.app.auth import Identity


def _auditor() -> Identity:
    return Identity(tenant_id="t-acme", user_id="alice", claims={}, roles=["auditor"])


@pytest.mark.asyncio
async def test_verdict_counts_hours_zero_is_since_install(monkeypatch: pytest.MonkeyPatch) -> None:
    """hours=0 must not apply a timestamp window filter (lifetime / since install)."""
    mc = MagicMock()
    mc.count_documents = AsyncMock(side_effect=[7, 1, 0])
    monkeypatch.setattr(database_mod, "mongo_collection", mc)
    monkeypatch.setattr(metrics_mod, "_ondemand_rbi_counts", AsyncMock(return_value={}))

    out = await metrics_mod.dashboard_verdict_counts(hours=0, principal=_auditor())
    assert out["window_hours"] == 0
    assert out["allow"] == 7
    first = mc.count_documents.await_args_list[0].args[0]
    assert "timestamp" not in first
