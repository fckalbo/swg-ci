"""E2 + PR20: dlp_cases helpers + SIEM case mapper."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from bson import ObjectId

from sidecar.app.dlp.cases import (
    CASE_STATUSES,
    QUEUE_STATUSES,
    default_case,
    normalize_case_status,
    serialize_case,
)
from sidecar.app.workers import siem_forwarder as siem


def test_default_and_serialize_case() -> None:
    raw = default_case(tenant_id="acme", correlation_id="c1", event_id="e1")
    assert raw["case_status"] == "open"
    assert raw["assignee"] is None
    ser = serialize_case(raw)
    assert ser["case_status"] == "open"
    assert ser["correlation_id"] == "c1"
    assert ser["event_id"] == "e1"
    assert ser["claims"]["crm"] is False
    assert ser["claims"]["ticketing"] is False
    assert ser["claims"]["auto_resolved"] is False
    assert "CRM" in (ser.get("honesty") or "") or "crm" in (ser.get("honesty") or "").lower()
    assert set(QUEUE_STATUSES) == {"open", "under_review", "dismissed", "resolved"}
    assert set(CASE_STATUSES) >= {"new", "assigned", "resolved", "false_positive", "open"}


def test_normalize_legacy_aliases() -> None:
    assert normalize_case_status("new") == "open"
    assert normalize_case_status("assigned") == "under_review"
    assert normalize_case_status("false_positive") == "dismissed"
    assert normalize_case_status("resolved") == "resolved"
    with pytest.raises(ValueError):
        normalize_case_status("ticketed")


def test_serialize_legacy_status() -> None:
    ser = serialize_case({"case_status": "assigned", "correlation_id": "c", "status_history": []})
    assert ser["case_status"] == "under_review"


def test_siem_event_from_dlp_includes_optional_case_fields() -> None:
    ev = siem.siem_event_from_dlp(
        {
            "_id": ObjectId(),
            "timestamp": datetime(2024, 6, 1, 12, 0, tzinfo=UTC),
            "tenant_id": "acme",
            "channel": "web",
            "verdict": "BLOCK",
            "match_count": 1,
            "correlation_id": "corr-1",
            "scan_path": "tap_stream",
            "case_id": "case-hex",
            "case_status": "assigned",
            "case_assignee": "soc@acme",
        }
    )
    assert ev is not None
    assert ev["details"]["case_id"] == "case-hex"
    assert ev["details"]["case_status"] == "assigned"
    assert ev["details"]["case_assignee"] == "soc@acme"


def test_siem_event_from_dlp_case() -> None:
    ev = siem.siem_event_from_dlp_case(
        {
            "_id": ObjectId(),
            "tenant_id": "acme",
            "correlation_id": "corr-1",
            "event_id": "e1",
            "case_status": "resolved",
            "assignee": "soc@acme",
            "notes": "closed",
            "updated_at": datetime(2024, 6, 2, 12, 0, tzinfo=UTC),
        }
    )
    assert ev is not None
    assert ev["event_type"] == "dlp_case"
    assert ev["verdict"] == "resolved"
    assert ev["source"]["collection"] == "dlp_cases"
    assert ev["details"]["correlation_id"] == "corr-1"
    assert ev["details"]["assignee"] == "soc@acme"


def test_siem_event_from_dlp_case_requires_correlation() -> None:
    assert siem.siem_event_from_dlp_case({"case_status": "new"}) is None
