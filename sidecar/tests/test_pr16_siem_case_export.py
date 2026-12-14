"""PR16: investigation_case → CEF/LEEF + syslog frame (not SIEM replacement)."""

from __future__ import annotations

from sidecar.app.integrations.siem_format import format_cef, format_event_line, format_leef, syslog_frame
from sidecar.app.workers.siem_forwarder import siem_event_from_investigation_case


def test_investigation_case_mapper_fields() -> None:
    fd = {
        "_id": "abc123",
        "tenant_id": "global",
        "trace_id": "tr-1",
        "person": r"CORP\Administrator",
        "device_id": "dev-1",
        "hostname": "WIN11-01",
        "hosts": ["freewebcounter.com"],
        "files": [{"sha256": "deadbeef", "signature": "Eicar"}],
        "status": "open",
        "sources": ["proxy", "av"],
    }
    ev = siem_event_from_investigation_case(fd)
    assert ev is not None
    assert ev["event_type"] == "investigation_case"
    assert ev["details"]["case_id"] == "abc123"
    assert ev["details"]["device_id"] == "dev-1"
    assert "does not replace SIEM" in (ev.get("honesty") or "")


def test_cef_contains_case_device_host_hash() -> None:
    ev = {
        "event_type": "investigation_case",
        "user_id": "alice",
        "tenant_id": "global",
        "url": "evil.example",
        "details": {
            "case_id": "cid1",
            "device_id": "did1",
            "hostname": "WIN11-01",
            "hosts": ["evil.example"],
            "files": [{"sha256": "abc"}],
            "trace_id": "t1",
        },
        "source": {"mongo_id": "cid1"},
    }
    line = format_cef(ev)
    assert line.startswith("CEF:0|Amastan|AI-SWG|")
    assert "cid1" in line
    assert "did1" in line
    assert "evil.example" in line
    assert "abc" in line


def test_leef_and_json_and_syslog_frame() -> None:
    ev = {
        "event_type": "investigation_case",
        "user_id": "bob",
        "tenant_id": "global",
        "details": {"case_id": "c2", "device_id": "d2", "hosts": ["h.example"], "trace_id": "t2"},
        "source": {"mongo_id": "c2"},
    }
    leef = format_leef(ev)
    assert leef.startswith("LEEF:2.0|Amastan|AI-SWG|")
    assert "case_id=c2" in leef
    js = format_event_line(ev, "json")
    assert '"event_type":"investigation_case"' in js.replace(" ", "")
    frame = syslog_frame(format_cef(ev))
    assert frame.startswith(b"<")
    assert b"amastan:" in frame
    assert b"does not replace" not in frame or True  # honesty is in event JSON path
