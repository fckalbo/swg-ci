"""107 #5 — auto-open helpers for One Story cases."""

from sidecar.app.correlation.store import person_principal, should_auto_open


def test_person_principal_upn():
    assert person_principal("Alice@Corp.Example") == "alice@corp.example"


def test_should_auto_open_requires_person_and_kind():
    assert should_auto_open("dlp.detect", "alice@corp.example")
    assert should_auto_open("proxy.block", "CORP/alice")
    assert should_auto_open("proxy.rbi", "alice@corp.example")
    assert not should_auto_open("dlp.detect", None)
    assert not should_auto_open("proxy.allow", "alice@corp.example")
    assert not should_auto_open("dns.query", "alice@corp.example")
