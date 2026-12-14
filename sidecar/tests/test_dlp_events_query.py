"""Unit tests for Admin DLP events filter builder (Wave 1b)."""

from __future__ import annotations

from sidecar.app.dlp.events_query import build_dlp_events_match


def test_default_view_is_violations() -> None:
    q = build_dlp_events_match(base={"tenant_id": "t1"})
    assert "$or" in q
    risks = q["$or"][0]["risk_action"]["$in"]
    assert "block" in risks
    assert "justify" in risks
    assert "alert" in risks


def test_view_all_omits_violation_or() -> None:
    q = build_dlp_events_match(view="all", base={"tenant_id": "t1"})
    assert "$or" not in q
    assert q["tenant_id"] == "t1"


def test_identity_and_path_filters() -> None:
    q = build_dlp_events_match(
        view="all",
        user_id="alice",
        device_id="win11-01",
        dest_class="usb",
        sensitivity_class="Confidential",
        scan_path="tap_stream",
    )
    assert q["user_id"] == "alice"
    assert q["device_id"] == "win11-01"
    assert q["dest_class"] == "usb"
    assert q["sensitivity_class"] == "Confidential"
    assert q["scan_path"] == "tap_stream"
