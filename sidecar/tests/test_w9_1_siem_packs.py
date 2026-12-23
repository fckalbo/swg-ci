"""W9-1 (R6): the Wazuh and Elastic packs are generated from schema v1 and never drift from it.

Design: docs/design/w9-1-siem-tls.md §6. Written before the generator: must fail on 6c46734a.
- ``SIEM_SCHEMA_V1_FIELDS`` lists every key a mapper can emit (top level and ``details.*``).
- ``scripts/integrations/gen_siem_packs.py`` has ``FIELD_MAP`` (field -> wazuh / ecs) and
  ``render_all()`` -> {repo-relative path: text}; the committed files equal its output.
"""

from __future__ import annotations

import datetime as dt
import importlib.util
from pathlib import Path
from typing import Any

from bson import ObjectId

from sidecar.app.workers import siem_forwarder as siem

ROOT = Path(__file__).resolve().parents[2]
GEN = ROOT / "scripts" / "integrations" / "gen_siem_packs.py"
PACK_FILES = {
    "monitoring/integrations/wazuh/amastan_decoders.xml",
    "monitoring/integrations/wazuh/amastan_rules.xml",
    "monitoring/integrations/elastic/amastan-siem-v1.ingest-pipeline.json",
    "monitoring/integrations/elastic/amastan-siem-v1.ecs-mapping.json",
}


def _load_generator():
    spec = importlib.util.spec_from_file_location("gen_siem_packs", GEN)
    assert spec is not None and spec.loader is not None, GEN
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _keys(event: dict[str, Any]) -> set[str]:
    out = {k for k in event}
    details = event.get("details")
    if isinstance(details, dict):
        out |= {f"details.{k}" for k in details}
    return out


def _every_mapper_fully_populated() -> list[dict[str, Any]]:
    now = dt.datetime(2026, 12, 22, 10, 0, tzinfo=dt.timezone.utc)
    oid = ObjectId()
    events = [
        siem.siem_event_from_admin_audit(
            {"_id": oid, "timestamp": now, "tenant_id": "t", "user_id": "u", "action": "a", "details": {}, "seq": 1}
        ),
        siem.siem_event_from_request(
            {
                "_id": oid, "timestamp": now, "verdict": "block", "url": "https://x.example/", "tenant_id": "t",
                "user_id": "u", "final_score": 0.9, "edge_score": 0.8, "heavy_score": 0.7, "ja3_hash": "j",
                "client_ip": "10.0.0.1", "decided_by": "edge", "device_id": "d", "page_text": "p", "channel": "web",
            }
        ),
        siem.siem_event_from_audit_checkpoint(
            {"_id": 7, "timestamp": now, "checkpoint": {"seq_from": 1, "seq_to": 7, "rows": 7, "head_hash": "h",
                                                        "prev_checkpoint": "p"}, "signature_b64": "s"},
            box_public_pem="pem",
        ),
        siem.siem_event_gap(label="requests(block)", gap_from=now.isoformat()),
        siem.siem_event_from_offline_heavy(
            {"_id": oid, "timestamp": now, "action": "blocked", "url": "https://x.example/", "tenant_id": "t",
             "user_id": "u", "final_score": 0.9, "heavy_score": 0.8, "milvus_sim": 0.7}
        ),
        siem.siem_event_from_dlp(
            {
                "_id": oid, "timestamp": now, "channel": "endpoint", "verdict": "BLOCK", "dest_host": "x.example",
                "tenant_id": "t", "user_id": "u", "triggered_rule": "r", "filename_meta": "f", "file_hash": "h",
                "dest_class": "c", "sensitivity_class": "s", "device_id": "d", "severity": "high",
                "partner_source": "p", "risk_action": "alert", "evidence_uri": "e", "correlation_id": "c",
                "scan_path": "tap_stream", "case_id": "k", "case_status": "new", "case_assignee": "a",
            }
        ),
        siem.siem_event_from_dlp_case(
            {"_id": oid, "updated_at": now, "correlation_id": "c", "case_status": "new", "tenant_id": "t",
             "assignee": "a", "event_id": "e", "notes": "n"}
        ),
        siem.siem_event_from_notification(
            {"_id": "k", "state": "open", "opened_at": now, "name": "n", "title": "t", "category": "c",
             "severity": "warning", "count": 2, "what_to_do": "w", "source": "s", "acked_by": "a"}
        ),
        siem.siem_event_from_investigation_case(
            {"_id": oid, "updated_at": now, "hosts": ["x.example"], "files": [{"sha256": "h"}], "tenant_id": "t",
             "person": "p", "status": "open", "trace_id": "tr", "device_id": "d", "hostname": "h", "site": "s",
             "qnames": ["q"], "sources": ["s"]}
        ),
    ]
    assert all(e is not None for e in events)
    return events


def test_schema_v1_field_list_covers_every_mapper() -> None:
    fields = set(siem.SIEM_SCHEMA_V1_FIELDS)
    emitted: set[str] = set()
    for event in _every_mapper_fully_populated():
        emitted |= _keys(event)
    missing = sorted(emitted - fields)
    assert not missing, f"emitted by a mapper but not in SIEM_SCHEMA_V1_FIELDS: {missing}"


def test_every_schema_v1_field_is_mapped_in_both_packs() -> None:
    gen = _load_generator()
    unmapped = [
        f for f in siem.SIEM_SCHEMA_V1_FIELDS
        if not (gen.FIELD_MAP.get(f) or {}).get("wazuh") or not (gen.FIELD_MAP.get(f) or {}).get("ecs")
    ]
    assert not unmapped, f"schema v1 fields without a Wazuh and an ECS mapping: {unmapped}"


def test_generated_packs_equal_committed_files() -> None:
    gen = _load_generator()
    rendered = gen.render_all()
    assert PACK_FILES <= set(rendered), sorted(rendered)
    for rel, text in rendered.items():
        path = ROOT / rel
        assert path.is_file(), f"generated but not committed: {rel}"
        assert path.read_text(encoding="utf-8") == text, f"{rel} differs: run scripts/integrations/gen_siem_packs.py"
