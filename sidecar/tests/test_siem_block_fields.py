"""W3-S1 F-158 / F-114: SIEM block fields and audit_checkpoint export."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from bson import ObjectId

from sidecar.app.workers import siem_forwarder as siem


def test_siem_block_event_carries_client_ip_decided_by_and_device() -> None:
    ts = datetime(2024, 6, 1, 12, 0, tzinfo=UTC)
    ev = siem.siem_event_from_request(
        {
            "_id": ObjectId(),
            "url": "https://evil.example/phish",
            "verdict": "block",
            "final_score": 0.91,
            "tenant_id": "acme",
            "user_id": "alice",
            "device_id": "dev-42",
            "client_ip": "10.213.0.50",
            "decided_by": "block_list",
            "timestamp": ts,
        }
    )
    assert ev is not None
    assert ev["event_type"] == "block"
    client_ip = ev.get("client_ip") or (ev.get("details") or {}).get("client_ip")
    decided_by = ev.get("decided_by") or (ev.get("details") or {}).get("decided_by")
    device_id = ev.get("device_id") or (ev.get("details") or {}).get("device_id")
    assert client_ip == "10.213.0.50"
    assert decided_by == "block_list"
    assert device_id == "dev-42"


def test_siem_event_from_audit_checkpoint() -> None:
    mapper = getattr(siem, "siem_event_from_audit_checkpoint", None)
    assert callable(mapper), "siem_event_from_audit_checkpoint must exist"
    doc = {
        "_id": 12,
        "checkpoint": {
            "seq_from": 1,
            "seq_to": 12,
            "head_hash": "abc123",
            "rows": 12,
        },
        "signature_b64": "c2ln",
        "timestamp": datetime(2024, 6, 1, 12, 0, tzinfo=UTC),
    }
    ev = mapper(doc, box_public_pem="-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----")
    assert ev is not None
    assert ev["event_type"] == "audit_checkpoint"
    details = ev.get("details") or {}
    assert details.get("seq_to") == 12 or (details.get("checkpoint") or {}).get("seq_to") == 12
    assert "signature_b64" in details or "signature" in details


def test_siem_registers_audit_checkpoint_export_hook() -> None:
    """F-114: wiring exists so each signed trail checkpoint is sent to the SIEM feed."""
    register = getattr(siem, "ensure_audit_checkpoint_siem_hook", None)
    assert callable(register), "ensure_audit_checkpoint_siem_hook must exist"
    # Idempotent install
    register()
    register()
    from sidecar.app import admin_audit_chain as aac

    hooks = getattr(aac, "_export_hooks", None)
    assert hooks is not None and len(hooks) >= 1
