"""Wave 1b-cases: serialize evidence honesty + ObjectId path shape."""

from __future__ import annotations

from sidecar.app.routes.dlp_events import _serialize_event


def test_serialize_evidence_not_configured_by_default() -> None:
    row = _serialize_event({"_id": "abc", "scan_path": "tap_stream", "risk_action": "alert"})
    assert row["evidence_status"] == "not_configured"
    assert row["evidence_configured"] is False
    assert row["evidence_uri"] is None


def test_serialize_evidence_available_when_uri_set() -> None:
    row = _serialize_event({"evidence_uri": "s3://swg-dlp/e1"})
    assert row["evidence_status"] == "available"
    assert row["evidence_configured"] is True
    assert row["evidence_uri"] == "s3://swg-dlp/e1"


def test_ai_prompt_preview_row_exposes_only_ai_would():
    extra = {"would": "block", "rule_id": "r-secret", "exception_id": "x-1", "phrase": "synthetic"}
    row = _serialize_event({"_id": "a", "channel": "ai_prompt", "risk_action": "preview", "extra": extra})
    assert row["ai_would"] == "block"
    assert "extra" not in row
    flat = repr(row)
    assert "r-secret" not in flat and "x-1" not in flat and "synthetic" not in flat


def test_ai_prompt_row_ai_would_is_record_or_none():
    rec = _serialize_event({"channel": "ai_prompt", "extra": {"would": "record"}})
    assert rec["ai_would"] == "record"
    assert _serialize_event({"channel": "ai_prompt", "extra": {"would": "other"}})["ai_would"] is None
    assert _serialize_event({"channel": "ai_prompt"})["ai_would"] is None


def test_non_ai_rows_have_no_ai_would():
    row = _serialize_event({"channel": "web", "extra": {"would": "block"}})
    assert "ai_would" not in row
