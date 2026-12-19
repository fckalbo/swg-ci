"""W2-PF11 / CTO ruling (23): a CA rotation with pinned Windows agents is a dual-trust transition.

- While a new CA is staged (pending confirm), desired state carries it as a box-signed order:
  ``trust.next_ca = {"ca_cert_pem", "ca_sha256", "signature"}``, the signature over the canonical
  ``{"ca_cert_pem", "kind": "swg-agent-trust-next-v1"}`` (W2-Q's signing code; a kind of its own,
  so an order to trust *in addition* can never stand for an order to trust *instead*). Without a
  staged CA there is no ``next_ca``; without the box key it is unsigned (the agent refuses it).
- The agent reports what it trusts: ``pinned_ca_sha256`` and ``next_ca_sha256`` (lowercase hex
  SHA-256 of the CA's DER, the format of the enrol answer's ``appliance_pin.ca_sha256``).
- The console counts, before confirm, the enrolled PCs that have not yet acknowledged the staged
  CA (and those whose agent is too old to say); after confirm, it shows each PC that trusts
  neither the live CA as pinned nor as next as "needs re-enrolment (the appliance CA changed)".
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
from unittest.mock import AsyncMock

import pytest
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from fastapi.testclient import TestClient

from sidecar.app.licensing.identity import BoxIdentity
from sidecar.app.pilot import desired_state as ds
from sidecar.app.pilot import software_signing as sw


def _box() -> BoxIdentity:
    key = Ed25519PrivateKey.generate()
    return BoxIdentity(
        deployment_id="dep-0123456789abcdef",
        private_pem=key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode(),
        public_pem=key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode(),
        created_at=0,
    )


def _verify(box: BoxIdentity, msg: bytes, sig_b64: str) -> None:
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    load_pem_public_key(box.public_pem.encode()).verify(base64.b64decode(sig_b64), msg)


def _ca(cn: str) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1)).not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(Encoding.PEM).decode()


def _sha(pem: str) -> str:
    return hashlib.sha256(x509.load_pem_x509_certificate(pem.encode()).public_bytes(Encoding.DER)).hexdigest()


LIVE, STAGED = _ca("Live CA"), _ca("Staged CA")


class _License:
    def has_feature(self, _feature) -> bool:
        return True


def _deps(monkeypatch, box, staged: str | None) -> None:
    monkeypatch.setattr(ds, "resolve_license_context", AsyncMock(return_value=_License()))
    monkeypatch.setattr(ds.policy_mod, "get_policy", AsyncMock(return_value={"version": 3}))
    monkeypatch.setattr(
        "sidecar.app.browser_catalog.deploy.desired_software", AsyncMock(return_value={"browsers": [], "available": []})
    )
    monkeypatch.setattr("sidecar.app.certificates.load_trust_material", lambda: {"ca_fingerprint": "AA", "ca_cert_pem": LIVE})
    monkeypatch.setattr("sidecar.app.certificates.staged_ca_for_agents", AsyncMock(return_value=staged))
    monkeypatch.setattr("sidecar.app.rbi_pending.peek_rbi_launch", AsyncMock(return_value=None))
    monkeypatch.setattr("sidecar.app.database.redis_client", None)
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: None)
    getter = AsyncMock(side_effect=box) if isinstance(box, Exception) else AsyncMock(return_value=box)
    monkeypatch.setattr("sidecar.app.licensing.identity.get_box_identity", getter)


# ---------- the signed order ----------


def test_next_order_has_its_own_kind() -> None:
    assert sw.TRUST_NEXT_KIND == "swg-agent-trust-next-v1" != sw.TRUST_KIND
    assert sw.trust_next_message("P") == b'{"ca_cert_pem":"P","kind":"swg-agent-trust-next-v1"}'
    assert sw.trust_next_message("P") != sw.trust_message("P")


@pytest.mark.asyncio
async def test_staged_ca_is_a_signed_next_order(monkeypatch) -> None:
    box = _box()
    _deps(monkeypatch, box, STAGED)
    body = await ds.build_desired_state("global", "dev-1")
    nxt = body["trust"]["next_ca"]
    assert nxt["ca_cert_pem"] == STAGED
    assert nxt["ca_sha256"] == _sha(STAGED)
    _verify(box, sw.trust_next_message(STAGED), nxt["signature"])
    _verify(
        box,
        sw.trust_next_message_v2(STAGED, counter=nxt.get("counter"), issued_at=nxt.get("issued_at")),
        nxt["signature_v2"],
    )
    with pytest.raises(InvalidSignature):  # not usable as a "trust instead" order
        _verify(box, sw.trust_message(STAGED), nxt["signature"])
    with pytest.raises(InvalidSignature):
        _verify(
            box,
            sw.trust_message_v2(STAGED, counter=nxt.get("counter"), issued_at=nxt.get("issued_at")),
            nxt["signature_v2"],
        )
    # The live order is unchanged (PEM); F-115 freshness is on signature_v2.
    assert body["trust"]["ca_cert_pem"] == LIVE
    _verify(box, sw.trust_message(LIVE), body["trust"]["signature"])
    _verify(
        box,
        sw.trust_message_v2(
            LIVE,
            counter=body["trust"].get("counter"),
            issued_at=body["trust"].get("issued_at"),
        ),
        body["trust"]["signature_v2"],
    )


@pytest.mark.asyncio
async def test_no_staged_ca_no_next_order(monkeypatch) -> None:
    _deps(monkeypatch, _box(), None)
    body = await ds.build_desired_state("global", "dev-1")
    assert "next_ca" not in body["trust"]


@pytest.mark.asyncio
async def test_next_order_unsigned_without_the_box_key(monkeypatch) -> None:
    _deps(monkeypatch, RuntimeError("Mongo unavailable"), STAGED)
    body = await ds.build_desired_state("global", "dev-1")
    assert "signature" not in body["trust"]["next_ca"]


# ---------- the agent's report ----------


class _FakeEndpoints:
    def __init__(self, doc: dict) -> None:
        self.doc = doc

    async def find_one(self, _query):
        return dict(self.doc)

    async def update_one(self, _query, update):
        self.doc.update(update.get("$set") or {})


def _ack(monkeypatch, extra: dict) -> dict:
    from sidecar.app import config as config_mod
    from sidecar.app import main as app_main
    from sidecar.app.pilot.routes import get_pilot_device

    coll = _FakeEndpoints({"device_id": "dev-1", "tenant_id": "global", "status": "active"})
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: coll)
    monkeypatch.setattr(config_mod, "PILOT_HTTP_STRICT", False)
    app_main.app.dependency_overrides[get_pilot_device] = lambda: {"device_id": "dev-1", "tenant_id": "global"}
    try:
        client = TestClient(app_main.app, base_url="http://testserver:8002")
        r = client.post(
            "/pilot/desired-state/ack",
            json={"applied_version": 3, "proxy_ok": True, "ca_ok": True, "appliance_pin": "pinned", **extra},
            headers={"Authorization": "Bearer aaa.bbb.ccc"},
        )
    finally:
        app_main.app.dependency_overrides.pop(get_pilot_device, None)
    assert r.status_code == 200, r.text
    return coll.doc["telemetry"]


def test_ack_records_the_pinned_and_next_ca(monkeypatch) -> None:
    telem = _ack(monkeypatch, {"pinned_ca_sha256": _sha(LIVE), "next_ca_sha256": _sha(STAGED).upper()})
    assert telem["pinned_ca_sha256"] == _sha(LIVE)
    assert telem["next_ca_sha256"] == _sha(STAGED)


def test_ack_drops_what_is_not_a_sha256(monkeypatch) -> None:
    telem = _ack(monkeypatch, {"pinned_ca_sha256": "<script>", "next_ca_sha256": "ab" * 40})
    assert telem["pinned_ca_sha256"] == "" and telem["next_ca_sha256"] == ""


# ---------- the console ----------


def _row(pinned: str | None, nxt: str | None = None) -> dict:
    telem = {"ca_ok": True, "appliance_pin": "pinned"}
    if pinned is not None:
        telem["pinned_ca_sha256"] = pinned
        telem["next_ca_sha256"] = nxt or ""
    return {"device_id": f"d-{pinned}-{nxt}", "status": "active", "telemetry": telem}


@pytest.mark.asyncio
async def test_before_confirm_the_console_counts_who_has_not_acknowledged(monkeypatch) -> None:
    from sidecar.app import certificates as certs

    rows = [
        _row(_sha(LIVE), _sha(STAGED)),  # acknowledged
        _row(_sha(STAGED)),  # already pinned the staged one
        _row(_sha(LIVE)),  # not yet
        _row(None),  # agent too old to say
    ]
    monkeypatch.setattr(certs, "load_trust_material", lambda: {"ca_fingerprint": "AA", "ca_cert_pem": LIVE})
    monkeypatch.setattr(certs, "staged_ca_for_agents", AsyncMock(return_value=STAGED))
    monkeypatch.setattr("sidecar.app.pilot.store.list_endpoints", AsyncMock(return_value=rows))
    out = await certs.trust_summary(principal=None)
    rot = out["rotation"]
    assert rot["staged_ca_sha256"] == _sha(STAGED)
    assert (rot["acknowledged"], rot["not_acknowledged"], rot["unknown"]) == (2, 1, 1), rot


@pytest.mark.asyncio
async def test_after_confirm_pcs_on_neither_ca_need_re_enrolment(monkeypatch) -> None:
    from sidecar.app import certificates as certs

    rows = [_row(_sha(STAGED)), _row(_sha(LIVE), _sha(STAGED)), _row(_sha(LIVE)), _row(None)]
    # Confirmed: the staged CA is now the live one, nothing is staged.
    monkeypatch.setattr(certs, "load_trust_material", lambda: {"ca_fingerprint": "BB", "ca_cert_pem": STAGED})
    monkeypatch.setattr(certs, "staged_ca_for_agents", AsyncMock(return_value=None))
    monkeypatch.setattr("sidecar.app.pilot.store.list_endpoints", AsyncMock(return_value=rows))
    out = await certs.trust_summary(principal=None)
    assert "rotation" not in out or out["rotation"] is None
    assert out["needs_reenrolment"] == 1


def test_endpoint_row_says_needs_re_enrolment() -> None:
    from sidecar.app.pilot import ca_transition as ct

    live = _sha(STAGED)  # confirmed: the staged CA is the live one
    assert ct.reenrol_needed(_row(_sha(LIVE))["telemetry"], live) is True
    assert ct.reenrol_needed(_row(_sha(LIVE), _sha(STAGED))["telemetry"], live) is False
    assert ct.reenrol_needed(_row(_sha(STAGED))["telemetry"], live) is False
    assert ct.reenrol_needed(_row(None)["telemetry"], live) is False  # cannot tell: not claimed


def test_the_computers_list_carries_the_flag() -> None:
    from pathlib import Path

    src = (Path(__file__).resolve().parents[1] / "app/pilot/admin_routes.py").read_text(encoding="utf-8")
    body = src[src.index("def _serialize_endpoint(") : src.index("async def _ad_names_by_host")]
    assert 'row["ca_reenrol_needed"]' in body
