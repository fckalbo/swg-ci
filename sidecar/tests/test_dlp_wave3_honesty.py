"""Wave 3 D1–D3 honesty helpers."""

from __future__ import annotations

from sidecar.app.dlp.evidence_store import evidence_status_for_uri, evidence_store_configured
from sidecar.app.dlp.extract import sniff_kind
from sidecar.app.dlp.mime_honesty import (
    classify_content_type,
    coverage_ledger,
    note_mime_disposition,
    should_skip_body_scan,
)


def test_multipart_is_explicit_skip() -> None:
    skip, disp, reason = should_skip_body_scan("multipart/form-data; boundary=x")
    assert skip is True
    assert disp == "skip_multipart"
    assert reason == "multipart_not_tapped"


def test_image_is_explicit_skip() -> None:
    skip, disp, _ = should_skip_body_scan("image/png")
    assert skip is True
    assert disp == "skip_image"


def test_mail_like_scanned() -> None:
    assert classify_content_type("message/rfc822") == "scan_mail_like"
    assert sniff_kind(b"From: a@b\n\n4111111111111111", content_type="message/rfc822") == "mail"


def test_pdf_and_json_still_scan() -> None:
    assert classify_content_type("application/pdf") == "scan"
    assert classify_content_type("application/json") == "scan"
    skip, _, _ = should_skip_body_scan("application/json")
    assert skip is False


def test_archive_is_explicit_skip() -> None:
    skip, disp, reason = should_skip_body_scan("application/zip")
    assert skip is True
    assert disp == "skip_archive"
    assert reason == "archive_not_extracted"


def test_oversized_skip(monkeypatch) -> None:
    monkeypatch.setenv("DLP_TAP_SKIP_OVERSIZED_BYTES", "1000")
    # Re-import config value used by mime_honesty
    from sidecar.app import config as config_mod
    from sidecar.app.dlp import mime_honesty as mh

    monkeypatch.setattr(config_mod, "DLP_TAP_SKIP_OVERSIZED_BYTES", 1000)
    monkeypatch.setattr(mh.config, "DLP_TAP_SKIP_OVERSIZED_BYTES", 1000)
    skip, disp, reason = mh.should_skip_body_scan("application/json", content_length=5000)
    assert skip is True
    assert disp == "skip_oversized"
    assert reason == "oversized_not_tapped"


def test_coverage_ledger_scanned_vs_skipped() -> None:
    """107: queue/status coverage_ledger — gaps shown, never 'prevented'."""
    before = coverage_ledger()
    note_mime_disposition("scan")
    note_mime_disposition("skip_image")
    after = coverage_ledger()
    assert after["scanned"] >= before["scanned"] + 1
    assert after["skipped"] >= before["skipped"] + 1
    assert "prevented" not in after
    assert "Skipped" in after["honesty"] or "prevent" in after["honesty"].lower()


def test_evidence_not_configured_without_env(monkeypatch) -> None:
    monkeypatch.delenv("DLP_EVIDENCE_MINIO_ENDPOINT", raising=False)
    assert evidence_store_configured() is False
    meta = evidence_status_for_uri(None)
    assert meta["evidence_status"] == "not_configured"


def test_evidence_configured_pending_without_uri(monkeypatch) -> None:
    monkeypatch.setenv("DLP_EVIDENCE_MINIO_ENDPOINT", "minio:9000")
    monkeypatch.setenv("DLP_EVIDENCE_BUCKET", "swg-dlp-evidence")
    assert evidence_store_configured() is True
    meta = evidence_status_for_uri(None)
    assert meta["evidence_status"] == "pending"
    assert meta["evidence_configured"] is True


def test_evidence_available_with_uri(monkeypatch) -> None:
    monkeypatch.setenv("DLP_EVIDENCE_MINIO_ENDPOINT", "minio:9000")
    meta = evidence_status_for_uri("s3://swg-dlp-evidence/t1/c1")
    assert meta["evidence_status"] == "available"
    assert meta["evidence_uri"] == "s3://swg-dlp-evidence/t1/c1"
