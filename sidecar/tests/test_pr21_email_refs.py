"""PR21: email_refs correlator join + mail-pack honesty (not a mail gateway)."""

from __future__ import annotations

from sidecar.app.correlation import store
from sidecar.app.correlation.store import is_email_event_kind, source_tab_for_kind


def test_email_kind_routing() -> None:
    assert is_email_event_kind("email.link")
    assert is_email_event_kind("lab.email_link")
    assert not is_email_event_kind("proxy.block")
    assert source_tab_for_kind("email.link") == "email"
    assert "email" in store.SOURCE_TABS


def test_email_honesty_claims() -> None:
    ser = store.serialize_case(
        {
            "_id": "abc",
            "tenant_id": "global",
            "trace_id": "t1",
            "status": "open",
            "email_refs": [{"message_id": "<x@y>", "kind": "email.link"}],
            "timeline": [],
            "hosts": [],
            "files": [],
            "dlp_event_ids": [],
            "sources": ["email"],
        }
    )
    assert ser is not None
    assert len(ser["email_refs"]) == 1
    assert ser["claims"]["mail_gateway"] is False
    assert ser["claims"]["crm"] is False
