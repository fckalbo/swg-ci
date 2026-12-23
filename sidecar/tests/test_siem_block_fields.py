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
    """F-114: wiring exists so each signed trail checkpoint is sent to the SIEM feed.

    Retargeted (W9-1 design §13.1 table, ruled R3 follow-up 4): the process-local hook is gone;
    the exporter starts a consumer labelled admin_audit_checkpoints on
    admin_audit_chain._checkpoints_coll() with siem_event_from_audit_checkpoint."""
    import asyncio
    from unittest.mock import MagicMock

    from sidecar.app import admin_audit_chain as aac
    from sidecar.app import database as database_mod

    seen: list[tuple] = []

    async def _consume(coll, pipeline, map_fn, label, queue, *, ops=None):
        seen.append((label, coll, map_fn))

    async def _idle(*_a, **_k):
        await asyncio.sleep(3600)

    async def _cfg():
        return {"enabled": True}

    cps = MagicMock(name="admin_audit_checkpoints")
    saved = {name: getattr(database_mod, name) for name in (
        "admin_audit_collection", "mongo_collection", "offline_heavy_actions_collection",
        "dlp_events_collection", "dlp_cases_collection", "investigation_cases_collection",
        "background_leader", "shutdown_event",
    )}
    patches = {
        (siem, "_consume_insert_stream"): _consume,
        (siem, "_siem_batch_delivery_worker"): _idle,
        (siem, "_siem_spill_drain_loop"): _idle,
        (siem, "get_log_export_config"): _cfg,
        (aac, "_checkpoints_coll"): lambda: cps,
    }
    originals = {k: getattr(*k) for k in patches}
    try:
        for (mod, name), value in patches.items():
            setattr(mod, name, value)
        for name in saved:
            if name.endswith("_collection"):
                setattr(database_mod, name, MagicMock(name=name))
        database_mod.background_leader = True
        database_mod.shutdown_event = None
        asyncio.run(asyncio.wait_for(siem._parallel_siem_consumers(MagicMock()), timeout=5.0))
    finally:
        for (mod, name), value in originals.items():
            setattr(mod, name, value)
        for name, value in saved.items():
            setattr(database_mod, name, value)
    by_label = {label: (coll, fn) for label, coll, fn in seen}
    assert "admin_audit_checkpoints" in by_label, sorted(by_label)
    coll, fn = by_label["admin_audit_checkpoints"]
    assert coll is cps and fn is siem.siem_event_from_audit_checkpoint
