"""W1-E: on the HTTP enrol listener (8001) desired-state is a bootstrap view only.

The agent learns the :8443 address from ``control_plane_url`` fetched on :8010 right after
enrolment (pilot-connector/internal/engine/health/reconcile.go:113,132). Under strict, that
answer carries nothing else: no CA, no software, no DLP policy, no RBI launch.
``control_plane_url`` comes from configuration only, never from Host / X-Forwarded-*.
"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.app.pilot import desired_state as ds
from sidecar.app.pilot.routes import get_pilot_device

DATA = "10.20.30.40"
MGMT = "10.20.30.41"
BOOTSTRAP_KEYS = {"version", "etag", "control_plane_url"}


class _License:
    def has_feature(self, _feature) -> bool:
        return True


def _appliance(monkeypatch: pytest.MonkeyPatch, *, data_ip: str = DATA) -> None:
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_MGMT_IP", MGMT)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", data_ip)
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 8002)
    monkeypatch.setattr(config_mod, "PILOT_CONTROL_PLANE_URL", "")
    monkeypatch.setattr(config_mod, "PILOT_DEFAULT_GATEWAY_HOST", data_ip)


def _full_state_deps(monkeypatch: pytest.MonkeyPatch, *, redis=None) -> None:
    monkeypatch.setattr(ds, "resolve_license_context", AsyncMock(return_value=_License()))
    monkeypatch.setattr(ds.policy_mod, "get_policy", AsyncMock(return_value={"version": 7}))
    monkeypatch.setattr(
        "sidecar.app.browser_catalog.deploy.desired_software",
        AsyncMock(
            return_value={
                "browsers": [
                    {"id": "chrome", "version": "1", "sha256": "ab" * 32, "url": "/pilot/packages/chrome/1"}
                ]
            }
        ),
    )
    monkeypatch.setattr(
        "sidecar.app.certificates.load_trust_material",
        lambda: {"ca_fingerprint": "AA:BB", "ca_cert_pem": "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----"},
    )
    monkeypatch.setattr(
        "sidecar.app.rbi_pending.peek_rbi_launch",
        AsyncMock(return_value={"id": "r1", "url": "https://rbi.example/s/1", "dest_host": "chatgpt.com"}),
    )
    monkeypatch.setattr("sidecar.app.database.redis_client", redis)
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: None)


# ---------- E2: default control_plane_url ----------


def test_default_control_plane_url_in_appliance_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    _appliance(monkeypatch)
    assert ds.resolve_control_plane_url("") == f"https://{DATA}:8443"


def test_default_empty_without_data_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    _appliance(monkeypatch, data_ip="")
    assert ds.resolve_control_plane_url("") == ""


def test_default_empty_without_tls_listener(monkeypatch: pytest.MonkeyPatch) -> None:
    _appliance(monkeypatch)
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 0)
    assert ds.resolve_control_plane_url("") == ""


def test_default_empty_outside_appliance_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    _appliance(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", False)
    assert ds.resolve_control_plane_url("") == ""


def test_default_refused_when_data_equals_mgmt(monkeypatch: pytest.MonkeyPatch) -> None:
    """Collapsed planes: the default still goes through validate_control_plane_url."""
    _appliance(monkeypatch, data_ip=MGMT)
    assert ds.resolve_control_plane_url("") == ""


def test_profile_and_env_win_over_default(monkeypatch: pytest.MonkeyPatch) -> None:
    _appliance(monkeypatch)
    assert ds.resolve_control_plane_url("https://10.9.9.9:8443") == "https://10.9.9.9:8443"
    monkeypatch.setattr(config_mod, "PILOT_CONTROL_PLANE_URL", "https://10.8.8.8:8443")
    assert ds.resolve_control_plane_url("") == "https://10.8.8.8:8443"


@pytest.mark.asyncio
async def test_redis_profile_url_wins_in_full_state(monkeypatch: pytest.MonkeyPatch) -> None:
    _appliance(monkeypatch)

    class _Redis:
        async def get(self, key):
            if key == "swg:client_gateway_profile":
                return json.dumps({"gateway_host": DATA, "control_plane_url": "https://10.7.7.7:8443"})
            return None

    _full_state_deps(monkeypatch, redis=_Redis())
    body = await ds.build_desired_state("global", "dev-1")
    assert body["control_plane_url"] == "https://10.7.7.7:8443"
    assert ds.bootstrap_view(body)["control_plane_url"] == "https://10.7.7.7:8443"


# ---------- E1: bootstrap view ----------


@pytest.mark.asyncio
async def test_bootstrap_view_has_exactly_agreed_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    _appliance(monkeypatch)
    monkeypatch.setattr(config_mod, "PILOT_FIREWALL_LOCK", False)
    _full_state_deps(monkeypatch)
    full = await ds.build_desired_state("global", "dev-1")
    assert full["trust"]["ca_cert_pem"] and full["software"]["browsers"] and "rbi_launch" in full
    view = ds.bootstrap_view(full)
    assert set(view) == BOOTSTRAP_KEYS
    assert view["version"] == full["version"]
    assert view["control_plane_url"] == f"https://{DATA}:8443"
    raw = json.dumps(view)
    for leaked in ("ca_cert_pem", "software", "trust", "dlp", "rbi_launch", "/pilot/packages"):
        assert leaked not in raw


@pytest.mark.asyncio
async def test_bootstrap_view_keeps_firewall_inputs_when_lock_on(monkeypatch: pytest.MonkeyPatch) -> None:
    """An empty firewall section is not a no-op for a PC that already has the lock:
    pilot-connector/internal/engine/firewall/platform_windows.go:27-30 deletes the rules when
    FirewallFingerprint(desired) is "". Keep exactly the fingerprint inputs, nothing else."""
    _appliance(monkeypatch)
    monkeypatch.setattr(config_mod, "PILOT_FIREWALL_LOCK", True)
    monkeypatch.setattr(config_mod, "PILOT_FIREWALL_APPROVED_DNS", ["10.0.0.53"])
    _full_state_deps(monkeypatch)
    full = await ds.build_desired_state("global", "dev-1")
    assert full["firewall"]["enabled"] is True
    view = ds.bootstrap_view(full)
    assert set(view) == BOOTSTRAP_KEYS | {"firewall", "network", "dns"}
    assert view["firewall"] == full["firewall"]
    assert view["network"] == {
        "gateway_host": full["network"]["gateway_host"],
        "http_port": full["network"]["http_port"],
        "https_port": full["network"]["https_port"],
    }
    assert view["dns"] == {"resolver_host": full["dns"]["resolver_host"]}
    raw = json.dumps(view)
    for leaked in ("ca_cert_pem", "software", "trust", "dlp", "rbi_launch", "proxy_mode", "bypass"):
        assert leaked not in raw


def _client(monkeypatch: pytest.MonkeyPatch, *, port: int) -> TestClient:
    _appliance(monkeypatch)
    monkeypatch.setattr(config_mod, "PILOT_FIREWALL_LOCK", False)
    _full_state_deps(monkeypatch)
    # TestClient's socket is ("testserver", <port of base_url>): make it the enrol listener.
    monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", 8001)
    monkeypatch.setattr(config_mod, "PILOT_HTTP_STRICT", True)
    monkeypatch.setattr(config_mod, "PILOT_HTTP_VALVE_DEVICES", frozenset())
    app_main.app.dependency_overrides[get_pilot_device] = lambda: {"device_id": "dev-1", "tenant_id": "global"}
    return TestClient(app_main.app, base_url=f"http://testserver:{port}")


@pytest.fixture(autouse=True)
def _clear_overrides():
    yield
    app_main.app.dependency_overrides.pop(get_pilot_device, None)


_EVIL_HEADERS = {
    "Authorization": "Bearer aaa.bbb.ccc",
    "Host": "evil.example:8443",
    "X-Forwarded-Host": "evil.example",
    "X-Forwarded-Proto": "https",
    "X-Forwarded-Port": "9443",
}


def test_http_8001_serves_bootstrap_only_and_ignores_host_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, port=8001)
    r = client.get("/pilot/desired-state", headers=_EVIL_HEADERS)
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) == BOOTSTRAP_KEYS
    assert body["control_plane_url"] == f"https://{DATA}:8443"
    assert "evil" not in r.text


def test_http_8002_serves_full_state(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, port=8002)
    r = client.get("/pilot/desired-state", headers=_EVIL_HEADERS)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["trust"]["ca_cert_pem"]
    assert body["software"]["browsers"]
    assert body["control_plane_url"] == f"https://{DATA}:8443"
    assert "evil" not in r.text


def test_http_8001_valve_device_gets_full_state(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, port=8001)
    monkeypatch.setattr(config_mod, "PILOT_HTTP_VALVE_DEVICES", frozenset({"dev-1"}))
    r = client.get("/pilot/desired-state", headers={"Authorization": f"Bearer {_valve_jwt('dev-1')}"})
    assert r.status_code == 200, r.text
    assert "trust" in r.json() and "software" in r.json()


def test_http_8001_strict_off_serves_full_state(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, port=8001)
    monkeypatch.setattr(config_mod, "PILOT_HTTP_STRICT", False)
    r = client.get("/pilot/desired-state", headers={"Authorization": "Bearer aaa.bbb.ccc"})
    assert r.status_code == 200, r.text
    assert "trust" in r.json()


def _valve_jwt(device_id: str) -> str:
    import base64

    payload = base64.urlsafe_b64encode(json.dumps({"device_id": device_id}).encode()).rstrip(b"=").decode()
    return f"aaa.{payload}.sig"


# ---------- Fix round 2 ----------

# P2-1: a bootstrap ack on strict 8001 must not make the endpoint "protected".


def _set_path(doc: dict, dotted: str, value) -> None:
    parts = dotted.split(".")
    cur = doc
    for p in parts[:-1]:
        cur = cur.setdefault(p, {})
    cur[parts[-1]] = value


class _FakeEndpoints:
    """Applies Mongo $set (dotted keys included) to one in-memory endpoint doc."""

    def __init__(self, doc: dict) -> None:
        self.doc = doc

    async def find_one(self, _query):
        return json.loads(json.dumps(self.doc, default=str))

    async def update_one(self, _query, update):
        for key, value in (update.get("$set") or {}).items():
            _set_path(self.doc, key, value)


def _ack_client(monkeypatch: pytest.MonkeyPatch, *, port: int, doc: dict) -> tuple[TestClient, _FakeEndpoints]:
    client = _client(monkeypatch, port=port)
    coll = _FakeEndpoints(doc)
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: coll)
    return client, coll


def _enrolled_doc(**extra) -> dict:
    from sidecar.app.util.timezone import utc_now

    doc = {"device_id": "dev-1", "tenant_id": "global", "status": "active", "last_heartbeat": utc_now()}
    doc.update(extra)
    return doc


_STUCK_ACK = {
    "applied_version": 7,
    "proxy_ok": True,  # the bootstrap view has no proxy obligation, so the agent says ok
    "ca_ok": True,
    "control_plane_url_rejected": True,
    "last_drift": "control_plane_url_rejected",
}


def _state(doc: dict) -> str:
    from datetime import datetime

    from sidecar.app.pilot.protection import attach_protection_fields

    row = dict(doc)
    if isinstance(row.get("last_heartbeat"), str):
        row["last_heartbeat"] = datetime.fromisoformat(row["last_heartbeat"])
    return attach_protection_fields(row)["protection_state"]


def test_bootstrap_ack_on_8001_is_not_protected(monkeypatch: pytest.MonkeyPatch) -> None:
    client, coll = _ack_client(monkeypatch, port=8001, doc=_enrolled_doc())
    r = client.post("/pilot/desired-state/ack", json=_STUCK_ACK, headers={"Authorization": "Bearer aaa.bbb.ccc"})
    assert r.status_code == 200, r.text
    assert _state(coll.doc) == "endpoint_only"
    assert coll.doc.get("protection_state") == "endpoint_only"
    assert coll.doc["desired_state_ack"]["bootstrap_only"] is True
    assert coll.doc["telemetry"]["bootstrap_only"] is True
    assert coll.doc["telemetry"]["control_plane_url_rejected"] is True


def test_bootstrap_ack_keeps_earlier_8443_telemetry(monkeypatch: pytest.MonkeyPatch) -> None:
    """A PC reverted from :8443 keeps its CA/browser telemetry; only the proxy claim is withdrawn."""
    doc = _enrolled_doc(telemetry={"proxy_ok": True, "ca_ok": True, "ca_fingerprint": "AA:BB", "installed_browsers": [{"id": "chrome"}]})
    client, coll = _ack_client(monkeypatch, port=8001, doc=doc)
    r = client.post("/pilot/desired-state/ack", json=_STUCK_ACK, headers={"Authorization": "Bearer aaa.bbb.ccc"})
    assert r.status_code == 200, r.text
    assert coll.doc["telemetry"]["ca_fingerprint"] == "AA:BB"
    assert coll.doc["telemetry"]["installed_browsers"] == [{"id": "chrome"}]
    assert _state(coll.doc) == "endpoint_only"


def test_full_ack_on_8002_still_protected(monkeypatch: pytest.MonkeyPatch) -> None:
    client, coll = _ack_client(monkeypatch, port=8002, doc=_enrolled_doc())
    ack = dict(_STUCK_ACK, control_plane_url_rejected=False, last_drift="")
    r = client.post("/pilot/desired-state/ack", json=ack, headers={"Authorization": "Bearer aaa.bbb.ccc"})
    assert r.status_code == 200, r.text
    assert "bootstrap_only" not in coll.doc["desired_state_ack"]
    assert _state(coll.doc) == "protected"


def test_valve_ack_on_8001_is_a_full_ack(monkeypatch: pytest.MonkeyPatch) -> None:
    client, coll = _ack_client(monkeypatch, port=8001, doc=_enrolled_doc())
    monkeypatch.setattr(config_mod, "PILOT_HTTP_VALVE_DEVICES", frozenset({"dev-1"}))
    ack = dict(_STUCK_ACK, control_plane_url_rejected=False, last_drift="")
    r = client.post("/pilot/desired-state/ack", json=ack, headers={"Authorization": f"Bearer {_valve_jwt('dev-1')}"})
    assert r.status_code == 200, r.text
    assert _state(coll.doc) == "protected"


# P3-1: IPv6 data address. The validator drops brackets, so no default rather than a broken URL.


def test_no_default_for_ipv6_data_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    _appliance(monkeypatch, data_ip="fd00::79")
    assert ds.default_control_plane_url() == ""
    assert ds.resolve_control_plane_url("") == ""


# P4-1: the firewall section is projected, so a key added to firewall_policy() later stays off :8010.


def test_bootstrap_firewall_is_projected() -> None:
    body = {
        "version": 1,
        "control_plane_url": "",
        "firewall": {"enabled": True, "approved_dns": ["10.0.0.53"], "future_secret": "x"},
        "network": {"gateway_host": DATA, "http_port": 80, "https_port": 443, "bypass": ["x"]},
        "dns": {"resolver_host": DATA, "mode": "none"},
    }
    view = ds.bootstrap_view(body)
    assert view["firewall"] == {"enabled": True, "approved_dns": ["10.0.0.53"]}
    assert "future_secret" not in json.dumps(view)


# Review P2: :8010 bootstrap must carry control-plane v2 fields so an agent with a v2
# high-water can accept the answer (not control_plane:old_form).


def test_bootstrap_view_copies_control_plane_v2_fields() -> None:
    body = {
        "version": 3,
        "control_plane_url": f"https://{DATA}:8443",
        "control_plane_url_signature": "v1sig",
        "control_plane_url_signature_v2": "v2sig",
        "control_plane_counter": 42,
        "control_plane_issued_at": "2026-12-18T12:00:00Z",
        "trust": {"ca_cert_pem": "LEAK"},
        "software": {"browsers": [{"id": "chrome"}]},
    }
    view = ds.bootstrap_view(body)
    assert view["control_plane_url"] == f"https://{DATA}:8443"
    assert view["control_plane_url_signature"] == "v1sig"
    assert view["control_plane_url_signature_v2"] == "v2sig"
    assert view["control_plane_counter"] == 42
    assert view["control_plane_issued_at"] == "2026-12-18T12:00:00Z"
    raw = json.dumps(view)
    assert "ca_cert_pem" not in raw
    assert "software" not in raw


def test_http_8010_bootstrap_carries_control_plane_v2(monkeypatch: pytest.MonkeyPatch) -> None:
    """:8010 desired-state answer includes v2 CP fields when the full state is signed."""
    client = _client(monkeypatch, port=8001)

    async def _signed_body(*_a, **_k):
        return {
            "version": 9,
            "control_plane_url": f"https://{DATA}:8443",
            "control_plane_url_signature": "sig-v1",
            "control_plane_url_signature_v2": "sig-v2",
            "control_plane_counter": 7,
            "control_plane_issued_at": "2026-12-18T12:00:00Z",
            "trust": {"ca_cert_pem": "LEAK"},
            "etag": "x",
        }

    monkeypatch.setattr(ds, "build_desired_state", _signed_body)
    r = client.get("/pilot/desired-state", headers={"Authorization": "Bearer aaa.bbb.ccc"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["control_plane_url_signature_v2"] == "sig-v2"
    assert body["control_plane_counter"] == 7
    assert body["control_plane_issued_at"] == "2026-12-18T12:00:00Z"
    assert "trust" not in body
