"""W3-S2 / F-055 + F-099 (API): server paging, filters, and CSV export for the admin trail."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin as admin_mod
from sidecar.app import admin_audit_chain
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_admin_routes_coverage import (
    PolicyRedis,
    _audit_setup,
    _mint_bearer,
    _patch_lifespan_deps,
)
from sidecar.tests.test_audit_chain_verify_w2 import MemColl, MemMeta
from sidecar.app import config as config_mod

KEY = "k" * 44


def _seed_rows() -> list[dict]:
    return [
        {
            "seq": 1,
            "timestamp": datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc),
            "user_id": "alice",
            "tenant_id": "global",
            "action": "blocklist_add",
            "details": {
                "domain": "evil.example",
                "source_ip": "203.0.113.9",
                "state": "completed",
                "channel": "console",
            },
        },
        {
            "seq": 2,
            "timestamp": datetime(2026, 12, 1, 11, 0, tzinfo=timezone.utc),
            "user_id": "bob",
            "tenant_id": "global",
            "action": "dlp_rule_create",
            "details": {
                "name": "PCI card",
                "rule_id": "rule-1",
                "source_ip": "203.0.113.10",
                "state": "completed",
                "channel": "console",
            },
        },
        {
            "seq": 3,
            "timestamp": datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc),
            "user_id": "alice",
            "tenant_id": "global",
            "action": "endpoint_delete",
            "details": {
                "device_ids": ["d-1"],
                "hostnames": ["pc-1"],
                "source_ip": "203.0.113.9",
                "state": "completed",
                "channel": "console",
            },
        },
    ]


@pytest.mark.asyncio
async def test_list_pages_with_after_seq_and_limit_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    coll, meta = MemColl(), MemMeta()
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    for row in _seed_rows():
        coll.rows.append(dict(row))
        if meta.doc is None:
            meta.doc = {"_id": "singleton", "last_seq": 0, "head_hash": None}
        meta.doc["last_seq"] = row["seq"]
        meta.doc["head_hash"] = f"h{row['seq']}"
        meta.doc["head_seq"] = row["seq"]

    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)

    page = await admin_audit_chain.list_audit_entries(
        coll, after_seq=1, limit=2, tenant_id_filter=None
    )
    assert [r["seq"] for r in page] == [2, 3]

    with pytest.raises(ValueError, match="1000"):
        await admin_audit_chain.list_audit_entries(coll, limit=1001)
    capped = await admin_audit_chain.list_audit_entries(coll, limit=1000)
    assert len(capped) <= 1000


@pytest.mark.asyncio
async def test_list_filters_by_action_target_and_admin(monkeypatch: pytest.MonkeyPatch) -> None:
    coll = MemColl()
    for row in _seed_rows():
        coll.rows.append(dict(row))
    out = await admin_audit_chain.list_audit_entries(
        coll, action="dlp_rule_create", admin="bob", target="PCI"
    )
    assert len(out) == 1
    assert out[0]["seq"] == 2
    assert out[0]["action"] == "dlp_rule_create"


def test_audit_list_route_accepts_paging_and_filters(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    """P3: after_seq / limit / filters must reach list_audit_entries via the admin route binding."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    sample = _seed_rows()[1:]
    list_mock = AsyncMock(return_value=sample)
    # Patch the name the route module binds (admin.list_audit_entries), not only the source module.
    monkeypatch.setattr(admin_mod, "list_audit_entries", list_mock)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.get(
            "/admin/audit",
            params={
                "after_seq": 1,
                "limit": 50,
                "action": "dlp_rule_create",
                "admin": "bob",
                "target": "PCI",
            },
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 200, r.text
    assert "entries" in r.json()
    list_mock.assert_awaited()
    kwargs = list_mock.await_args.kwargs
    assert kwargs.get("after_seq") == 1
    assert kwargs.get("limit") == 50
    assert kwargs.get("action") == "dlp_rule_create"
    assert kwargs.get("admin") == "bob"
    assert kwargs.get("target") == "PCI"


def test_audit_csv_export_has_c3_columns(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(
        admin_mod,
        "list_audit_entries",
        AsyncMock(return_value=_seed_rows()),
    )
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"])
    with TestClient(app_main.app) as client:
        r = client.get(
            "/admin/audit/export.csv",
            params={"action": "blocklist_add"},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 200, r.text
    text = r.text
    header = text.splitlines()[0]
    for col in (
        "Time (UTC)",
        "Admin",
        "Action",
        "Target",
        "Details",
        "From where",
        "Channel",
    ):
        assert col in header, header
    assert "evil.example" in text or "blocklist_add" in text
