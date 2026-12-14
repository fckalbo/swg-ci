"""Notifications → SIEM: one event per state change, CEF severity, no flood from 30 s syncs."""

from __future__ import annotations

from datetime import UTC, datetime

from sidecar.app.integrations.siem_format import format_event_line
from sidecar.app.workers import siem_forwarder as sf

ROW = {
    "_id": "am:HostDiskSpaceCritical:node1", "name": "HostDiskSpaceCritical", "title": "Disk almost full",
    "category": "system", "severity": "critical", "state": "open", "count": 2, "source": "alertmanager",
    "what_to_do": "Free space or grow the disk.", "opened_at": datetime(2026, 11, 2, 9, 0, tzinfo=UTC),
}


def test_open_event_shape():
    ev = sf.siem_event_from_notification(dict(ROW))
    assert ev["event_type"] == "notification" and ev["verdict"] == "open"
    assert ev["details"]["occurrence"] == 2 and ev["details"]["category"] == "system"
    assert ev["timestamp"].startswith("2026-11-02T09:00")
    assert ev["url"] is None and ev["admin_user"] is None


def test_acknowledged_carries_admin_and_time():
    row = dict(ROW, state="acknowledged", acked_by="kc-admin-1", acked_at=datetime(2026, 11, 2, 9, 5, tzinfo=UTC))
    ev = sf.siem_event_from_notification(row)
    assert ev["admin_user"] == "kc-admin-1" and ev["timestamp"].startswith("2026-11-02T09:05")


def test_unknown_state_not_forwarded():
    assert sf.siem_event_from_notification(dict(ROW, state="weird")) is None


def test_cef_line_uses_title_and_severity():
    line = format_event_line(sf.siem_event_from_notification(dict(ROW)), "cef")
    assert line.startswith("CEF:0|Amastan|AI-SWG|1.0|notification:HostDiskSpaceCritical|Disk almost full|9|")
    assert "cs1=am:HostDiskSpaceCritical:node1" in line and "cnt=2" in line


def test_pipeline_ignores_sync_only_updates():
    """last_seen-only updates (every 30 s) must not match; state / count changes must."""
    ors = sf.NOTIFICATION_PIPELINE[0]["$match"]["$or"]
    fields = {next(iter(c)) for c in ors}
    assert fields == {"operationType", "updateDescription.updatedFields.state", "updateDescription.updatedFields.count"}


def test_forwarder_starts_without_env_url() -> None:
    """UI-configured SIEM forwarding must work: the leader always starts the forwarder (it idles until a
    destination exists) instead of gating on SIEM_WEBHOOK_URL."""
    from pathlib import Path

    src = (Path(__file__).resolve().parents[1] / "app" / "main.py").read_text()
    start = src.index('create_tracked_task(siem_forwarder_task(), name="siem_forwarder")')
    assert "if (config.SIEM_WEBHOOK_URL" not in src[max(0, start - 300) : start]
