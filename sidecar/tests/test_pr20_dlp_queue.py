"""PR20: DLP compliance queue FF + status model + honesty (not CRM)."""

from __future__ import annotations

from sidecar.app.dlp import cases as dlp_cases


def test_queue_status_payload_ff_off(monkeypatch) -> None:
    monkeypatch.setattr(dlp_cases.config, "FF_DLP_QUEUE", False)
    p = dlp_cases.queue_status_payload()
    assert p["configured"] is False
    assert p["ff_dlp_queue"] is False
    assert p["status"] == "disabled"
    assert p["claims"]["crm"] is False
    assert p["claims"]["ticketing"] is False
    assert p["claims"]["auto_resolved"] is False
    hon = p["honesty"] or ""
    assert "CRM" in hon or "crm" in hon.lower()
    assert "ticketing" in hon.lower()


def test_queue_status_payload_ff_on(monkeypatch) -> None:
    monkeypatch.setattr(dlp_cases.config, "FF_DLP_QUEUE", True)
    p = dlp_cases.queue_status_payload()
    assert p["configured"] is True
    assert p["status"] == "queue_ready"
    assert set(p["statuses"]) == {"dismissed", "open", "resolved", "under_review"}


def test_normalize_transition_vocab() -> None:
    assert dlp_cases.normalize_case_status("open") == "open"
    assert dlp_cases.normalize_case_status("under_review") == "under_review"
    assert dlp_cases.normalize_case_status("dismissed") == "dismissed"
    assert dlp_cases.normalize_case_status("resolved") == "resolved"
