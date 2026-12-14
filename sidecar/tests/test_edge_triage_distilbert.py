"""DistilBERT triage bands: allow < 0.99, grey to 0.998, block at/above."""

from unittest.mock import AsyncMock

import pytest

from sidecar.app import classifier
from sidecar.app import config


@pytest.mark.asyncio
async def test_direct_allow_below_fetch_cut(monkeypatch: pytest.MonkeyPatch) -> None:
    milvus = AsyncMock(return_value=0.9)
    heavy = AsyncMock(return_value=(0.9, 0.9))
    monkeypatch.setattr(classifier, "slow_path_milvus_only", milvus)
    monkeypatch.setattr(classifier, "slow_path_full_parallel", heavy)
    final, heavy_score, _, milvus_only = await classifier._apply_edge_score_triage(
        0.5, "https://ok.example/", "https://ok.example/"
    )
    assert (final, heavy_score, milvus_only) == (0.5, None, False)
    milvus.assert_not_awaited()
    heavy.assert_not_awaited()


@pytest.mark.asyncio
async def test_direct_block_at_distilbert_cut(monkeypatch: pytest.MonkeyPatch) -> None:
    heavy = AsyncMock(return_value=(0.1, 0.1))
    monkeypatch.setattr(classifier, "slow_path_full_parallel", heavy)
    final, heavy_score, _, _ = await classifier._apply_edge_score_triage(
        0.998, "https://phish.example/", "https://phish.example/"
    )
    assert (final, heavy_score) == (0.998, None)
    heavy.assert_not_awaited()


@pytest.mark.asyncio
async def test_keep3_rollback_constants() -> None:
    assert config.KEEP3_EDGE_FETCH_BELOW == 0.3
    assert config.KEEP3_EDGE_BLOCK_AT == 0.7
