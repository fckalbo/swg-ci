"""Broken-hunt 2026-12-21 AG-04 / AG-07: what the Computers list gets for each PC.

AG-04: every agent reports the interactive Windows user (``os_user``, heartbeat and ack), but the
row never carried it as ``user``, so "Signed in" was always "—" and search by user found nothing.
AG-07: the ack writes ``needs_agent_update`` / ``refused`` / ``appliance_pin`` into telemetry,
but the row did not carry them, so a PC refusing its orders still showed "On the path".
"""

from __future__ import annotations

import datetime as dt
from types import SimpleNamespace

from sidecar.app.pilot.admin_routes import _serialize_endpoint


def _ctx():
    return SimpleNamespace(is_valid=True, status=SimpleNamespace(value="valid"))


def _row(doc):
    now = dt.datetime.now(dt.timezone.utc)
    return _serialize_endpoint(doc, ctx=_ctx(), stale_cutoff=now - dt.timedelta(days=30), ad_name_by_host={})


def _doc(**extra):
    doc = {
        "device_id": "dev-1",
        "tenant_id": "t1",
        "hostname": "WIN11-01",
        "status": "active",
        "last_heartbeat": dt.datetime.now(dt.timezone.utc),
        "telemetry": {"proxy_ok": True, "ca_ok": True},
    }
    doc.update(extra)
    return doc


def test_signed_in_user_comes_from_the_heartbeat() -> None:
    row = _row(_doc(os_user="CORP\\amina"))
    assert row["user"] == "CORP\\amina"


def test_signed_in_user_prefers_the_latest_telemetry() -> None:
    row = _row(_doc(os_user="CORP\\old", telemetry={"proxy_ok": True, "os_user": "CORP\\amina"}))
    assert row["user"] == "CORP\\amina"


def test_no_user_reported_stays_empty() -> None:
    row = _row(_doc())
    assert not row.get("user")


def test_needs_agent_update_and_refusals_reach_the_row() -> None:
    row = _row(
        _doc(
            telemetry={
                "proxy_ok": True,
                "appliance_pin": "missing",
                "needs_agent_update": True,
                "refused": ["network:pin_lost", "ca:unsigned"],
            }
        )
    )
    assert row["needs_agent_update"] is True
    assert row["appliance_pin"] == "missing"
    assert row["refused"] == ["network:pin_lost", "ca:unsigned"]


def test_a_pinned_agent_refusing_nothing() -> None:
    row = _row(_doc(telemetry={"proxy_ok": True, "appliance_pin": "pinned", "needs_agent_update": False, "refused": []}))
    assert row["needs_agent_update"] is False
    assert row["refused"] == []


def test_refusals_are_bounded_strings() -> None:
    row = _row(_doc(telemetry={"refused": ["x" * 400, 7, None] + ["a"] * 50}))
    assert len(row["refused"]) <= 32
    assert all(isinstance(code, str) and len(code) <= 128 for code in row["refused"])
