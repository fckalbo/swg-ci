"""Stronger unit tests for reporting spine (no live Redis/Mongo required)."""

from __future__ import annotations

from datetime import UTC, datetime
from email.message import EmailMessage
from unittest.mock import MagicMock, patch

import pytest

from sidecar.app.reporting.catalog import RETENTION_CAPS, get_report, list_catalog
from sidecar.app.reporting.pdf_util import build_simple_pdf
from sidecar.app.reporting.scheduler import due_now
from sidecar.app.reporting.time_window import compute_window, period_exceeds_retention


def test_catalog_has_three_reports_with_pdf():
    items = list_catalog()
    ids = {i["report_id"] for i in items}
    # Ops brief added in 9eef659.
    assert ids == {"web_activity_summary", "dlp_detections", "fleet_readiness", "ops_brief", "genai_usage"}
    for it in items:
        assert "pdf" in it["formats"]
        if it["report_id"] != "ops_brief":  # narrative brief: HTML + PDF, no table to export
            assert "csv" in it["formats"]


def test_get_report_unknown():
    assert get_report("nope") is None
    assert get_report("web_activity_summary")["default_schedule_cadence"] == "daily"


def test_retention_caps_match_plan():
    assert RETENTION_CAPS == {
        "hourly": 48,
        "daily": 90,
        "weekly": 52,
        "monthly": 24,
        "yearly": 5,
    }


def test_yearly_hard_block_vs_30d():
    assert period_exceeds_retention("yearly", 30) is True
    assert period_exceeds_retention("weekly", 30) is False
    assert period_exceeds_retention("monthly", 30) is False


@pytest.mark.parametrize(
    "period,boundary",
    [
        ("hourly", "rolling"),
        ("daily", "rolling"),
        ("weekly", "calendar"),
        ("yearly", "calendar"),
    ],
)
def test_compute_window_shapes(period, boundary):
    now = datetime(2026, 6, 15, 10, 30, 0, tzinfo=UTC)
    w = compute_window(period, boundary=boundary, now=now, tz_name="UTC")
    assert w["from_ts"] < w["to_ts"]
    assert w["period"] == period
    assert w["boundary"] == boundary


def test_pdf_bytes_are_pdf():
    blob = build_simple_pdf(
        title="Unit",
        sections=[("Metrics", ["k", "v"], [["a", "1"], ["b", "2"]])],
        footer="honesty",
    )
    assert blob.startswith(b"%PDF-1.4")
    assert b"%%EOF" in blob


def test_scheduler_due_hourly_on_minute_zero():
    sched = {"cadence": "hourly", "local_time": "08:00"}
    assert due_now(sched, datetime(2026, 1, 1, 3, 0, tzinfo=UTC)) is True
    assert due_now(sched, datetime(2026, 1, 1, 3, 1, tzinfo=UTC)) is False


def test_scheduler_due_daily_at_local_time():
    sched = {"cadence": "daily", "local_time": "08:00"}
    assert due_now(sched, datetime(2026, 1, 1, 8, 0, tzinfo=UTC)) is True
    assert due_now(sched, datetime(2026, 1, 1, 9, 0, tzinfo=UTC)) is False


def test_smtp_status_not_configured(monkeypatch):
    from sidecar.app import config
    from sidecar.app.reporting import smtp_send

    monkeypatch.setattr(config, "REPORT_SMTP_HOST", "")
    st = smtp_send.smtp_status()
    assert st["configured"] is False
    assert st["status"] == "not_configured"


def test_smtp_send_uses_smtplib(monkeypatch, tmp_path):
    from sidecar.app import config
    from sidecar.app.reporting import smtp_send

    monkeypatch.setattr(config, "REPORT_SMTP_HOST", "smtp.example")
    monkeypatch.setattr(config, "REPORT_SMTP_PORT", 2525)
    monkeypatch.setattr(config, "REPORT_SMTP_FROM", "reports@test.local")
    monkeypatch.setattr(config, "REPORT_SMTP_STARTTLS", False)
    monkeypatch.setattr(config, "REPORT_SMTP_USER", "")
    monkeypatch.setattr(config, "REPORT_SMTP_PASSWORD", "")
    monkeypatch.setattr(config, "REPORT_SMTP_SSL", False)

    att = tmp_path / "r.csv"
    att.write_text("csv_schema_version,1\n", encoding="utf-8")

    mock_smtp = MagicMock()
    mock_cm = MagicMock()
    mock_cm.__enter__.return_value = mock_smtp
    mock_cm.__exit__.return_value = False

    with patch("sidecar.app.reporting.smtp_send.smtplib.SMTP", return_value=mock_cm) as ctor:
        out = smtp_send._send_sync(
            recipients=["ops@example.com"],
            subject="Amastan report",
            body_text="body",
            attachment_path=str(att),
            attachment_name="r.csv",
            content_type="text/csv",
        )
    assert out["ok"] is True
    assert out["left_network"] is True
    # W9-SEC1 Q14 (RULING (CTO) W9-SEC1 R1, item 5): the client is built unconnected and connects
    # through W9-5's pinned connect; the name (TLS server name, certificate), the port and the
    # timeout are still all asserted.
    ctor.assert_called_once_with(timeout=30)
    mock_cm.connect.assert_called_once_with("smtp.example", 2525)
    assert mock_cm._host == "smtp.example"
    with patch("sidecar.app.mail_engine.egress_pin.connect", return_value="sock") as pinned:
        assert mock_cm._get_socket("smtp.example", 2525, 30) == "sock"
    pinned.assert_called_once_with("smtp.example", 2525, 30)
    mock_smtp.ehlo.assert_called()
    mock_smtp.send_message.assert_called_once()
    sent_msg = mock_smtp.send_message.call_args[0][0]
    assert isinstance(sent_msg, EmailMessage)
    assert sent_msg["Subject"] == "Amastan report"
    assert sent_msg["X-Amastan-Left-Network"] == "true"


def test_smtp_send_rejects_empty_recipients(monkeypatch):
    from sidecar.app import config
    from sidecar.app.reporting import smtp_send

    monkeypatch.setattr(config, "REPORT_SMTP_HOST", "smtp.example")
    out = smtp_send._send_sync(
        recipients=["  "],
        subject="t",
        body_text="b",
        attachment_path=None,
        attachment_name=None,
        content_type=None,
    )
    assert out["ok"] is False
    assert out["error"] == "no_recipients"
