"""Unit tests for endpoint protection_state derivation."""

from datetime import timedelta

from sidecar.app.pilot.protection import attach_protection_fields, compute_protection_state
from sidecar.app.util.timezone import utc_now


def test_protected_when_proxy_ok():
    now = utc_now()
    doc = {
        "status": "active",
        "last_heartbeat": now,
        "desired_state_ack": {"proxy_ok": True, "ca_ok": True},
    }
    assert compute_protection_state(doc) == "protected"


def test_endpoint_only_bypass():
    now = utc_now()
    doc = {
        "status": "active",
        "last_heartbeat": now,
        "telemetry": {"proxy_ok": False},
    }
    assert compute_protection_state(doc) == "endpoint_only"
    row = attach_protection_fields(doc)
    assert row["bypass_alert"] is True


def test_offline_stale_heartbeat():
    stale = utc_now() - timedelta(days=30)
    doc = {
        "status": "active",
        "last_heartbeat": stale,
        "desired_state_ack": {"proxy_ok": True},
    }
    cutoff = utc_now() - timedelta(days=7)
    assert compute_protection_state(doc, stale_cutoff=cutoff) == "offline"


def test_unmanaged_revoked():
    doc = {"status": "revoked", "last_heartbeat": utc_now()}
    assert compute_protection_state(doc) == "unmanaged"
