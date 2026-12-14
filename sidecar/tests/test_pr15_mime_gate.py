"""PR15 MIME allow/skip + upload HOLD decide helpers."""

from sidecar.app.scan import mime_gate


def test_html_skipped():
    d = mime_gate.should_scan_response(content_type="text/html; charset=utf-8")
    assert d["scan"] is False
    assert "mime" in d["reason"] or "skip" in d["reason"]


def test_json_skipped():
    d = mime_gate.should_scan_response(content_type="application/json")
    assert d["scan"] is False


def test_octet_stream_scanned():
    d = mime_gate.should_scan_response(
        content_type="application/octet-stream",
        content_disposition='attachment; filename="eicar.com"',
    )
    assert d["scan"] is True


def test_openxml_scanned():
    d = mime_gate.should_scan_response(
        content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    )
    assert d["scan"] is True


def test_attachment_without_ct():
    d = mime_gate.should_scan_response(
        content_type=None,
        content_disposition="attachment; filename=x.bin",
    )
    assert d["scan"] is True
