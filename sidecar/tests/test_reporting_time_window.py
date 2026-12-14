"""Unit tests for reporting time_window + retention hard-block."""

from datetime import UTC, datetime

from sidecar.app.reporting.time_window import compute_window, period_exceeds_retention


def test_rolling_daily_window_length():
    now = datetime(2026, 10, 30, 12, 0, 0, tzinfo=UTC)
    w = compute_window("daily", boundary="rolling", now=now, tz_name="UTC")
    assert w["period"] == "daily"
    assert w["boundary"] == "rolling"
    assert abs((w["to_ts"] - w["from_ts"]) - 86400) < 1


def test_calendar_monthly_starts_day_one():
    now = datetime(2026, 10, 30, 12, 0, 0, tzinfo=UTC)
    w = compute_window("monthly", boundary="calendar", now=now, tz_name="UTC")
    assert w["from_iso"].startswith("2026-10-01T00:00:00")


def test_yearly_exceeds_default_retention():
    assert period_exceeds_retention("yearly", 30) is True
    assert period_exceeds_retention("daily", 30) is False
    assert period_exceeds_retention("monthly", 30) is False  # 30d == 30d
    assert period_exceeds_retention("hourly", 30) is False


def test_invalid_period_raises():
    try:
        compute_window("biweekly")
        assert False, "expected ValueError"
    except ValueError as exc:
        assert "invalid_period" in str(exc)
