"""Classify cache TTL helper (H2-5 polish)."""

from __future__ import annotations

import pytest

from sidecar.app import config as config_mod
from sidecar.app.policy.cache_invalidation import get_classify_cache_ttl_seconds


def test_cache_ttl_defaults_to_one_hour() -> None:
    """Default TTL is 3600 seconds."""
    assert get_classify_cache_ttl_seconds() == 3600


def test_cache_ttl_capped_at_one_hour(monkeypatch: pytest.MonkeyPatch) -> None:
    """TTL cannot exceed 3600 seconds."""
    monkeypatch.setattr(config_mod, "CLASSIFY_CACHE_TTL_SECONDS", 99999)
    assert get_classify_cache_ttl_seconds() == 3600


def test_cache_ttl_minimum_one_second(monkeypatch: pytest.MonkeyPatch) -> None:
    """TTL is at least 1 second."""
    monkeypatch.setattr(config_mod, "CLASSIFY_CACHE_TTL_SECONDS", 0)
    assert get_classify_cache_ttl_seconds() == 1
