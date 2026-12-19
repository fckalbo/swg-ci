"""W2-Q (F-002): the sidecar signs what the Windows agent installs with the box key.

The agent pins the box key from its bundle and refuses a CA or package the key did not sign
(pilot-connector/internal/pin). Both sides must write the same canonical bytes: the vector below
is pinned here and in pilot-connector/internal/pin/pin_test.go. Keys are test-only.
"""

from __future__ import annotations

import base64
import hashlib
from unittest.mock import AsyncMock

import pytest
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from fastapi.testclient import TestClient

from sidecar.app.licensing.identity import BoxIdentity
from sidecar.app.pilot import desired_state as ds
from sidecar.app.pilot import software_signing as sw

# ---------- shared vector (same literals in pilot-connector/internal/pin/pin_test.go) ----------

# TEST-ONLY key: Ed25519 seed = sha256(b"amastan-w2q-test-vector-only"). Never a real key.
_VECTOR_SEED = hashlib.sha256(b"amastan-w2q-test-vector-only").digest()
VECTOR_PUB_SHA256 = "bbaad1b9b800adf31772d7f8f74e5bf1155d0a296249861e6473f74f7d09b750"
VECTOR = [
    (
        {
            "id": "chrome",
            "version": "131.0.6778.86",
            "url": "/pilot/packages/chrome/131.0.6778.86",
            "sha256": "ab" * 32,
        },
        '{"args":[],"kind":"swg-agent-software-v1","name":"chrome","sha256":"abababababababababababababababababababababababababababababababab","url":"/pilot/packages/chrome/131.0.6778.86","version":"131.0.6778.86"}',
        "bnmC/CzXRoJEiRwe4L+l6Ka0ELdcGuPRpsNZ7Nz1sAVQzYBcOwwQCdSmlnlLkmGbU56AXVDBb7LQNorZTcZ4Ag==",
    ),
    (
        {
            "id": 'x"\\\n\t\b\f\r\x01\x7fé\U0001F600<>&/',
            "version": "1",
            "url": "/u",
            "sha256": "00",
            "args": ["/qn", "a b"],
        },
        '{"args":["/qn","a b"],"kind":"swg-agent-software-v1","name":"x\\"\\\\\\n\\t\\b\\f\\r\\u0001\\u007f\\u00e9\\ud83d\\ude00<>&/","sha256":"00","url":"/u","version":"1"}',
        "Mxx9wZnijc6W+MHa1L/CjOmLGjiSHTNL7rGIXLdmbMB15UBn7vS09d7adqwJCbpKNxqLQrA7UzmITrBsecEICA==",
    ),
]
VECTOR_TRUST_PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
VECTOR_TRUST_MSG = '{"ca_cert_pem":"-----BEGIN CERTIFICATE-----\\nMIIB\\n-----END CERTIFICATE-----\\n","kind":"swg-agent-trust-v1"}'
VECTOR_TRUST_SIG = "qN/si7Tdk/xpPjYALDxXyoiOaKze14K5ce19NV3ctzs4Cep+ZXRNJu/yPK20P3CHzPg+BR5D6kM7N5b8VtPoBQ=="
VECTOR_CONTROL_PLANE_URL = "https://203.0.113.50:8443"
VECTOR_CONTROL_PLANE_MSG = (
    '{"control_plane_url":"https://203.0.113.50:8443","kind":"swg-agent-control-plane-v1"}'
)
VECTOR_CONTROL_PLANE_SIG = (
    "OnwWKspCFAzLCB6AWOleYZQfbVnOVWGc0zty2DXTuf+ncjyLEax4zPFMIUIWMNO3VHuvS1fshEyTvtvMImpmDw=="
)

# F-115 / F-130 v2-form vectors (same literals in pilot-connector/internal/pin/pin_test.go).
VECTOR_FRESH_ISSUED_AT = "2026-12-18T12:00:00Z"
VECTOR_FRESH_SOFT_MSG = (
    '{"args":[],"counter":1,"issued_at":"2026-12-18T12:00:00Z","kind":"swg-agent-software-v2",'
    '"name":"chrome","sha256":"abababababababababababababababababababababababababababababababab",'
    '"url":"/pilot/packages/chrome/131.0.6778.86","version":"131.0.6778.86"}'
)
VECTOR_FRESH_SOFT_SIG = "eoEKJOcVFZmG08eqLGXu6J8YXWs2MzAAgVSfNVw4GpPMFS88E45KKx8oQyhNlJ1lL3ItYfj1QfH0tpF8PKGnDw=="
VECTOR_FRESH_TRUST_MSG = (
    '{"ca_cert_pem":"-----BEGIN CERTIFICATE-----\\nMIIB\\n-----END CERTIFICATE-----\\n",'
    '"counter":1,"issued_at":"2026-12-18T12:00:00Z","kind":"swg-agent-trust-v2"}'
)
VECTOR_FRESH_TRUST_SIG = "KHPHz1acER6dAcBZVIW3khv5pympmH3TD8yHtB3qAH93D2RZUGB0JkF9roGFboSLS0WQnbgyraW4/hxQOa0zCQ=="
VECTOR_FRESH_NEXT_MSG = (
    '{"ca_cert_pem":"-----BEGIN CERTIFICATE-----\\nMIIB\\n-----END CERTIFICATE-----\\n",'
    '"counter":1,"issued_at":"2026-12-18T12:00:00Z","kind":"swg-agent-trust-next-v2"}'
)
VECTOR_FRESH_NEXT_SIG = "P+otuPpEgrm4fyejcxi567HlCsgFLJqyibuBr1Muaj1ZpZ21WA9IyqwlW/SZ/qryG2EM/nsuYg3qu21yi0y3Bg=="
VECTOR_FRESH_CP_MSG = (
    '{"control_plane_url":"https://203.0.113.50:8443","counter":1,"host":"203.0.113.50",'
    '"issued_at":"2026-12-18T12:00:00Z","kind":"swg-agent-control-plane-v2","port":"8443"}'
)
VECTOR_FRESH_CP_SIG = "odF3c6APTNl59a2LicsZIOnffRxTJCp0lI69mGmSFWR9KL+3vZq+69905rINF4l9BpU586RN069FxSU5mDmoAg=="


def _box(seed: bytes | None = None) -> BoxIdentity:
    key = Ed25519PrivateKey.from_private_bytes(seed) if seed else Ed25519PrivateKey.generate()
    return BoxIdentity(
        deployment_id="dep-0123456789abcdef",
        private_pem=key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode(),
        public_pem=key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode(),
        created_at=0,
    )


def _verify(box: BoxIdentity, msg: bytes, sig_b64: str) -> None:
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    load_pem_public_key(box.public_pem.encode()).verify(base64.b64decode(sig_b64), msg)


@pytest.mark.parametrize("entry,msg,sig", VECTOR)
def test_software_signature_over_the_canonical_entry(entry, msg, sig) -> None:
    box = _box(_VECTOR_SEED)
    assert sw.software_message(entry) == msg.encode("ascii")
    assert sw.sign_software({"browsers": [entry]}, box.sign)["browsers"][0]["signature"] == sig


def test_trust_signature_vector() -> None:
    box = _box(_VECTOR_SEED)
    assert sw.trust_message(VECTOR_TRUST_PEM) == VECTOR_TRUST_MSG.encode("ascii")
    assert sw.sign_trust({"ca_cert_pem": VECTOR_TRUST_PEM}, box.sign)["signature"] == VECTOR_TRUST_SIG
    assert sw.public_key_sha256(box.public_pem) == VECTOR_PUB_SHA256


def test_control_plane_signature_vector() -> None:
    box = _box(_VECTOR_SEED)
    assert sw.control_plane_message(VECTOR_CONTROL_PLANE_URL) == VECTOR_CONTROL_PLANE_MSG.encode("ascii")
    sig = base64.b64encode(box.sign(sw.control_plane_message(VECTOR_CONTROL_PLANE_URL))).decode("ascii")
    assert sig == VECTOR_CONTROL_PLANE_SIG


def test_fresh_form_vectors() -> None:
    """F-115 / F-130: v2 shared vectors match the Go agent (counter, issued_at, host, port)."""
    box = _box(_VECTOR_SEED)
    entry = {
        "id": "chrome",
        "version": "131.0.6778.86",
        "url": "/pilot/packages/chrome/131.0.6778.86",
        "sha256": "ab" * 32,
        "counter": 1,
        "issued_at": VECTOR_FRESH_ISSUED_AT,
    }
    assert sw.software_message_v2(entry) == VECTOR_FRESH_SOFT_MSG.encode("ascii")
    assert base64.b64encode(box.sign(sw.software_message_v2(entry))).decode() == VECTOR_FRESH_SOFT_SIG
    # v1 signature bytes must never verify the v2 message (kind strings differ).
    with pytest.raises(InvalidSignature):
        _verify(box, sw.software_message_v2(entry), VECTOR[0][2])
    assert (
        sw.trust_message_v2(VECTOR_TRUST_PEM, counter=1, issued_at=VECTOR_FRESH_ISSUED_AT)
        == VECTOR_FRESH_TRUST_MSG.encode("ascii")
    )
    assert (
        base64.b64encode(
            box.sign(sw.trust_message_v2(VECTOR_TRUST_PEM, counter=1, issued_at=VECTOR_FRESH_ISSUED_AT))
        ).decode()
        == VECTOR_FRESH_TRUST_SIG
    )
    assert (
        sw.trust_next_message_v2(VECTOR_TRUST_PEM, counter=1, issued_at=VECTOR_FRESH_ISSUED_AT)
        == VECTOR_FRESH_NEXT_MSG.encode("ascii")
    )
    assert (
        base64.b64encode(
            box.sign(sw.trust_next_message_v2(VECTOR_TRUST_PEM, counter=1, issued_at=VECTOR_FRESH_ISSUED_AT))
        ).decode()
        == VECTOR_FRESH_NEXT_SIG
    )
    assert (
        sw.control_plane_message_v2(VECTOR_CONTROL_PLANE_URL, counter=1, issued_at=VECTOR_FRESH_ISSUED_AT)
        == VECTOR_FRESH_CP_MSG.encode("ascii")
    )
    assert (
        base64.b64encode(
            box.sign(
                sw.control_plane_message_v2(VECTOR_CONTROL_PLANE_URL, counter=1, issued_at=VECTOR_FRESH_ISSUED_AT)
            )
        ).decode()
        == VECTOR_FRESH_CP_SIG
    )


def test_signature_covers_every_field() -> None:
    box = _box()
    entry = {"id": "chrome", "version": "1", "url": "/pilot/packages/chrome/1", "sha256": "ab" * 32}
    sig = sw.sign_software({"browsers": [entry]}, box.sign)["browsers"][0]["signature"]
    _verify(box, sw.software_message(entry), sig)
    for field, value in (("id", "firefox"), ("version", "2"), ("url", "http://203.0.113.9/e.msi"), ("sha256", "cd" * 32), ("args", ["/x"])):
        with pytest.raises(InvalidSignature):
            _verify(box, sw.software_message({**entry, field: value}), sig)


def test_trust_without_pem_is_not_signed() -> None:
    assert "signature" not in sw.sign_trust({"ca_fingerprint": "", "ca_cert_pem": ""}, _box().sign)


# ---------- desired state carries the signatures ----------


class _License:
    def has_feature(self, _feature) -> bool:
        return True


_PEM = "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n"


def _deps(monkeypatch: pytest.MonkeyPatch, box: BoxIdentity | Exception) -> None:
    monkeypatch.setattr(ds, "resolve_license_context", AsyncMock(return_value=_License()))
    monkeypatch.setattr(ds.policy_mod, "get_policy", AsyncMock(return_value={"version": 3}))
    row = {"id": "chrome", "version": "1", "sha256": "ab" * 32, "url": "/pilot/packages/chrome/1"}
    monkeypatch.setattr(
        "sidecar.app.browser_catalog.deploy.desired_software",
        AsyncMock(return_value={"browsers": [dict(row)], "available": [dict(row, id="firefox")]}),
    )
    monkeypatch.setattr("sidecar.app.certificates.load_trust_material", lambda: {"ca_fingerprint": "AA", "ca_cert_pem": _PEM})
    monkeypatch.setattr("sidecar.app.rbi_pending.peek_rbi_launch", AsyncMock(return_value=None))
    monkeypatch.setattr("sidecar.app.database.redis_client", None)
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: None)
    getter = AsyncMock(side_effect=box) if isinstance(box, Exception) else AsyncMock(return_value=box)
    monkeypatch.setattr("sidecar.app.licensing.identity.get_box_identity", getter)


@pytest.mark.asyncio
async def test_desired_state_signs_ca_and_every_package(monkeypatch: pytest.MonkeyPatch) -> None:
    box = _box()
    _deps(monkeypatch, box)
    monkeypatch.setattr(ds, "resolve_control_plane_url", lambda _redis="": "https://203.0.113.50:8443")
    body = await ds.build_desired_state("global", "dev-1")
    trust = body["trust"]
    _verify(box, sw.trust_message(trust["ca_cert_pem"]), trust["signature"])
    _verify(
        box,
        sw.trust_message_v2(
            trust["ca_cert_pem"],
            counter=trust.get("counter"),
            issued_at=trust.get("issued_at"),
        ),
        trust["signature_v2"],
    )
    assert int(trust.get("counter") or 0) > 0
    assert trust.get("issued_at")
    rows = body["software"]["browsers"] + body["software"]["available"]
    assert len(rows) == 2
    for row in rows:
        _verify(box, sw.software_message(row), row["signature"])
        _verify(
            box,
            sw.software_message_v2(row, counter=row.get("counter"), issued_at=row.get("issued_at")),
            row["signature_v2"],
        )
        assert int(row.get("counter") or 0) > 0
    assert body["control_plane_url"] == "https://203.0.113.50:8443"
    assert int(body.get("control_plane_counter") or 0) > 0
    _verify(box, sw.control_plane_message(body["control_plane_url"]), body["control_plane_url_signature"])
    _verify(
        box,
        sw.control_plane_message_v2(
            body["control_plane_url"],
            counter=body.get("control_plane_counter"),
            issued_at=body.get("control_plane_issued_at"),
        ),
        body["control_plane_url_signature_v2"],
    )


@pytest.mark.asyncio
async def test_desired_state_unsigned_when_box_identity_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    _deps(monkeypatch, RuntimeError("Mongo unavailable"))
    body = await ds.build_desired_state("global", "dev-1")
    assert "signature" not in body["trust"]
    assert all("signature" not in row for row in body["software"]["browsers"])


@pytest.mark.asyncio
async def test_sign_counter_is_time_based_and_survives_redis_loss(monkeypatch: pytest.MonkeyPatch) -> None:
    """Counter = max(now_ms, last+1); Redis flush / missing Redis must not restart at 1."""
    sw.reset_local_sign_counters_for_test()
    monkeypatch.setattr("sidecar.app.database.redis_client", None)
    first = await sw.next_sign_counter("swg-agent-software-v2", now_ms=1_700_000_000_000)
    assert first == 1_700_000_000_000
    second = await sw.next_sign_counter("swg-agent-software-v2", now_ms=1_700_000_000_000)
    assert second == first + 1
    # Simulate Redis flush: process-local last still advances; never restarts at 1.
    third = await sw.next_sign_counter("swg-agent-software-v2", now_ms=1)
    assert third == second + 1
    assert third > 1


@pytest.mark.asyncio
async def test_sign_counter_redis_cas(monkeypatch: pytest.MonkeyPatch) -> None:
    store: dict[str, str] = {}

    class _Redis:
        async def eval(self, script, numkeys, key, now):  # noqa: ANN001
            assert numkeys == 1
            last = int(store.get(key) or "0")
            now_i = int(now)
            nxt = max(now_i, last + 1)
            store[key] = str(nxt)
            return nxt

    sw.reset_local_sign_counters_for_test()
    monkeypatch.setattr("sidecar.app.database.redis_client", _Redis())
    a = await sw.next_sign_counter("swg-agent-trust-v2", now_ms=5_000)
    b = await sw.next_sign_counter("swg-agent-trust-v2", now_ms=5_000)
    assert a == 5_000 and b == 5_001
    # After a flush the key is gone; wall-clock now_ms still prevents a tiny counter.
    store.clear()
    c = await sw.next_sign_counter("swg-agent-trust-v2", now_ms=9_000)
    assert c == 9_000


# ---------- enrol answer fingerprints ----------


def _ca_pem() -> bytes:
    import datetime as dt

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "Test Appliance CA")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(Encoding.PEM)


@pytest.mark.asyncio
async def test_enrol_fingerprints_are_the_bundle_files(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    ca = _ca_pem()
    (tmp_path / "ca.crt").write_bytes(ca)
    monkeypatch.setenv("SWG_CERTS_DIR", str(tmp_path))
    box = _box()
    monkeypatch.setattr("sidecar.app.licensing.identity.get_box_identity", AsyncMock(return_value=box))
    pin = await sw.appliance_pin()
    der_ca = x509.load_pem_x509_certificate(ca).public_bytes(Encoding.DER)
    assert pin["ca_sha256"] == hashlib.sha256(der_ca).hexdigest()
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    der_key = load_pem_public_key(box.public_pem.encode()).public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    assert pin["box_key_sha256"] == hashlib.sha256(der_key).hexdigest()


@pytest.mark.asyncio
async def test_enrol_fingerprints_absent_without_appliance_ca(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    monkeypatch.setenv("SWG_CERTS_DIR", str(tmp_path))  # no ca.crt
    monkeypatch.setattr("sidecar.app.licensing.identity.get_box_identity", AsyncMock(return_value=_box()))
    assert await sw.appliance_pin() == {}


@pytest.mark.asyncio
async def test_enrol_fingerprints_absent_without_box_identity(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    (tmp_path / "ca.crt").write_bytes(_ca_pem())
    monkeypatch.setenv("SWG_CERTS_DIR", str(tmp_path))
    monkeypatch.setattr(
        "sidecar.app.licensing.identity.get_box_identity", AsyncMock(side_effect=RuntimeError("Mongo unavailable"))
    )
    assert await sw.appliance_pin() == {}


# ---------- ack: pin state and refusals reach the endpoint row ----------


class _FakeEndpoints:
    def __init__(self, doc: dict) -> None:
        self.doc = doc

    async def find_one(self, _query):
        return dict(self.doc)

    async def update_one(self, _query, update):
        self.doc.update(update.get("$set") or {})


@pytest.mark.parametrize(
    "ack_extra,needs_update",
    [
        ({"appliance_pin": "pinned"}, False),
        ({"appliance_pin": "missing", "refused": ["ca:no_pin"]}, True),
        ({}, True),  # an agent from before the pin verifies nothing
    ],
)
def test_ack_records_pin_state_and_refusals(monkeypatch: pytest.MonkeyPatch, ack_extra, needs_update) -> None:
    from sidecar.app import config as config_mod
    from sidecar.app import main as app_main
    from sidecar.app.pilot.routes import get_pilot_device

    coll = _FakeEndpoints({"device_id": "dev-1", "tenant_id": "global", "status": "active"})
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: coll)
    monkeypatch.setattr(config_mod, "PILOT_HTTP_STRICT", False)
    app_main.app.dependency_overrides[get_pilot_device] = lambda: {"device_id": "dev-1", "tenant_id": "global"}
    try:
        client = TestClient(app_main.app, base_url="http://testserver:8002")
        ack = {"applied_version": 3, "proxy_ok": True, "ca_ok": True, **ack_extra}
        r = client.post("/pilot/desired-state/ack", json=ack, headers={"Authorization": "Bearer aaa.bbb.ccc"})
    finally:
        app_main.app.dependency_overrides.pop(get_pilot_device, None)
    assert r.status_code == 200, r.text
    telem = coll.doc["telemetry"]
    assert telem["needs_agent_update"] is needs_update
    assert telem["appliance_pin"] == ack_extra.get("appliance_pin", "unknown")
    assert telem["refused"] == ack_extra.get("refused", [])
