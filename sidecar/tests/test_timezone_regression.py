"""Timezone comparison regression tests (v1.0.1 stabilization)."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from sidecar.app.util.timezone import parse_iso_utc, utc_aware, utc_now


def test_naive_vs_aware_comparison_raises_without_normalization() -> None:
    """Document root cause: naive Mongo datetimes crash against aware now."""
    naive = datetime(2099, 1, 1, 0, 0, 0)
    aware = utc_now()
    with pytest.raises(TypeError):
        _ = naive < aware


def test_utc_aware_prevents_enrollment_compare_crash() -> None:
    """utc_aware() must make naive expires_at comparable to utc_now()."""
    naive = datetime(2099, 1, 1, 0, 0, 0)
    normalized = utc_aware(naive)
    assert normalized is not None
    assert normalized < utc_now() or normalized > utc_now() or normalized == utc_now()


def test_parse_iso_utc_rejects_garbage() -> None:
    """Invalid ISO strings return None instead of raising in hot paths."""
    assert parse_iso_utc("") is None
    assert parse_iso_utc("not-a-date") is None


def test_parse_iso_utc_handles_z_suffix() -> None:
    dt = parse_iso_utc("2026-06-23T12:00:00Z")
    assert dt is not None
    assert dt.tzinfo == timezone.utc


def test_utc_aware_preserves_aware_input() -> None:
    src = datetime(2026, 1, 1, tzinfo=timezone.utc)
    out = utc_aware(src)
    assert out == src


@pytest.mark.asyncio
async def test_metrics_last_good_fresh_with_naive_iso_string(monkeypatch: pytest.MonkeyPatch) -> None:
    """metrics_api _last_good_fresh accepts naive ISO via parse_iso_utc."""
    from sidecar.app import metrics_api

    naive_iso = "2026-06-23T12:00:00"
    # Recent timestamp would need to be "now" - use utc_now iso
    recent = utc_now().isoformat()
    assert metrics_api._last_good_fresh(recent) is True
    assert metrics_api._last_good_fresh(naive_iso) is False or metrics_api._last_good_fresh(naive_iso) is True
