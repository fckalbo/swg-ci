"""Broken-hunt 2026-12-21, hunt-p2-agent round 2.

1. proxy_mode "none": the appliance has no client gateway address (nothing configured, or only a
   placeholder and no usable SWG_DATA_IP), so the agent sets no proxy and the PC is off the path.
   The appliance records what it sent; the row and protection state say so, whatever an old agent
   reports as proxy_ok.
2. /pilot/dlp/justify (and the event-level justification) are cleaned before storing: control
   and format (bidi) characters dropped, one line, at most 500 characters.
"""

from __future__ import annotations

import datetime as dt
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.app.pilot import dlp_routes
from sidecar.app.pilot.admin_routes import _serialize_endpoint
from sidecar.app.pilot.protection import compute_protection_state
from sidecar.app.pilot.routes import get_pilot_device

from sidecar.tests.test_pilot_strict_bootstrap import _FakeEndpoints, _client, _enrolled_doc


@pytest.fixture(autouse=True)
def _clear_overrides():
    yield
    app_main.app.dependency_overrides.pop(get_pilot_device, None)


# ---------- 1. proxy_mode none ----------


def _no_gateway_client(monkeypatch: pytest.MonkeyPatch, doc: dict) -> tuple[TestClient, _FakeEndpoints]:
    client = _client(monkeypatch, port=8002)
    monkeypatch.setattr(config_mod, "PILOT_DEFAULT_GATEWAY_HOST", "")
    coll = _FakeEndpoints(doc)
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: coll)
    return client, coll


def test_desired_state_none_is_recorded_and_the_pc_is_off_the_path(monkeypatch: pytest.MonkeyPatch) -> None:
    client, coll = _no_gateway_client(monkeypatch, _enrolled_doc())
    r = client.get("/pilot/desired-state", headers={"Authorization": "Bearer aaa.bbb.ccc"})
    assert r.status_code == 200, r.text
    assert r.json()["network"]["proxy_mode"] == "none"
    assert coll.doc["desired_proxy_mode"] == "none"

    # An old agent acks proxy_ok=true (no proxy obligation): still not protected.
    ack = {"applied_version": 7, "proxy_ok": True, "ca_ok": True, "last_drift": ""}
    r = client.post("/pilot/desired-state/ack", json=ack, headers={"Authorization": "Bearer aaa.bbb.ccc"})
    assert r.status_code == 200, r.text
    assert coll.doc["protection_state"] == "endpoint_only"


def test_desired_state_direct_is_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    client, coll = _no_gateway_client(monkeypatch, _enrolled_doc(desired_proxy_mode="none"))
    monkeypatch.setattr(config_mod, "PILOT_DEFAULT_GATEWAY_HOST", "10.20.30.40")
    r = client.get("/pilot/desired-state", headers={"Authorization": "Bearer aaa.bbb.ccc"})
    assert r.status_code == 200, r.text
    assert r.json()["network"]["proxy_mode"] == "direct"
    assert coll.doc["desired_proxy_mode"] == "direct"


def test_protection_state_none_is_endpoint_only() -> None:
    now = dt.datetime.now(dt.timezone.utc)
    doc = {"status": "active", "last_heartbeat": now, "telemetry": {"proxy_ok": True, "ca_ok": True}}
    assert compute_protection_state(doc) == "protected"
    assert compute_protection_state({**doc, "desired_proxy_mode": "none"}) == "endpoint_only"


def test_row_says_no_gateway() -> None:
    now = dt.datetime.now(dt.timezone.utc)
    doc = {
        "device_id": "d",
        "tenant_id": "t",
        "status": "active",
        "last_heartbeat": now,
        "desired_proxy_mode": "none",
        "telemetry": {"proxy_ok": True, "ca_ok": True},
    }
    ctx = SimpleNamespace(is_valid=True, status=SimpleNamespace(value="valid"))
    row = _serialize_endpoint(doc, ctx=ctx, stale_cutoff=now - dt.timedelta(days=30), ad_name_by_host={})
    assert row["no_gateway"] is True
    assert row["desired_proxy_mode"] == "none"
    assert row["protection_state"] == "endpoint_only"
    doc["desired_proxy_mode"] = "direct"
    row = _serialize_endpoint(doc, ctx=ctx, stale_cutoff=now - dt.timedelta(days=30), ad_name_by_host={})
    assert row["no_gateway"] is False


# ---------- 2. justification cleaned on the appliance ----------


class _Licence:
    def has_feature(self, _feature) -> bool:
        return True


def _justify_client(monkeypatch: pytest.MonkeyPatch) -> tuple[TestClient, list[dict]]:
    stored: list[dict] = []

    async def _settle(**kwargs):
        stored.append(kwargs)

    monkeypatch.setattr(dlp_routes, "resolve_license_context", AsyncMock(return_value=_Licence()))
    monkeypatch.setattr(dlp_routes, "get_active_lic_id", AsyncMock(return_value="lic-1"))
    monkeypatch.setattr(dlp_routes, "settle_dlp_event", _settle)
    app_main.app.dependency_overrides[get_pilot_device] = lambda: {"device_id": "dev-1", "tenant_id": "global"}
    return TestClient(app_main.app), stored


def _post(client: TestClient, justification: str):
    return client.post(
        "/pilot/dlp/justify",
        json={"correlation_id": "corr-00000001", "justification": justification},
        headers={"Authorization": "Bearer aaa.bbb.ccc"},
    )


def test_raw_justify_post_is_cleaned_before_storing(monkeypatch: pytest.MonkeyPatch) -> None:
    client, stored = _justify_client(monkeypatch)
    raw = "  Board pack\r\n\tfor the ‮auditor‬\x00\x07 <b>x</b>  "
    r = _post(client, raw)
    assert r.status_code == 200, r.text
    assert stored[-1]["justification"] == "Board pack for the auditor <b>x</b>"


def test_raw_justify_post_is_capped_at_500(monkeypatch: pytest.MonkeyPatch) -> None:
    client, stored = _justify_client(monkeypatch)
    r = _post(client, "é" * 512)
    assert r.status_code == 200, r.text
    assert stored[-1]["justification"] == "é" * 500


def test_raw_justify_post_too_short_once_cleaned_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    client, stored = _justify_client(monkeypatch)
    r = _post(client, "‮\x00ok\n\x01")
    assert r.status_code == 422, r.text
    assert stored == []


def test_event_level_justification_is_cleaned() -> None:
    assert dlp_routes.clean_justification("a\nb‏\x1bc") == "a bc"
    assert dlp_routes.clean_justification("\x00‮") == ""


def test_event_model_cleans_justification() -> None:
    ev = dlp_routes.EndpointDlpEvent(path="C:/x", justification="line1\nline2\u202e\x00")
    assert ev.justification == "line1 line2"
    assert dlp_routes.EndpointDlpEvent(path="C:/x", justification="\x00\u202e").justification is None
