"""W4-CA: dual-CA staging covers both interception and control-plane CAs.

Extends PF11: while staged, desired state publishes next control-plane CA (pin)
and next interception CA (OS/browser store). Agents trust {pinned, next} for
:8443 and install interception into the OS trust store. No second staging channel.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
from unittest.mock import AsyncMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from sidecar.app.licensing.identity import BoxIdentity
from sidecar.app.pilot import desired_state as ds
from sidecar.app.pilot import software_signing as sw

APPLIANCE_CN = "Amastan Appliance CA"
INTERCEPTION_CN = "Amastan Interception CA"


def _box() -> BoxIdentity:
    key = Ed25519PrivateKey.generate()
    return BoxIdentity(
        deployment_id="dep-0123456789abcdef",
        private_pem=key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode(),
        public_pem=key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode(),
        created_at=0,
    )


def _ca(cn: str) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, cn)])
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
    return cert.public_bytes(Encoding.PEM).decode()


def _sha(pem: str) -> str:
    return hashlib.sha256(
        x509.load_pem_x509_certificate(pem.encode()).public_bytes(Encoding.DER)
    ).hexdigest()


def _verify(box: BoxIdentity, msg: bytes, sig_b64: str) -> None:
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    load_pem_public_key(box.public_pem.encode()).verify(base64.b64decode(sig_b64), msg)


LIVE_APPLIANCE = _ca("Live Appliance CA")
LIVE_INTERCEPTION = _ca("Live Interception CA")
STAGED_APPLIANCE = _ca(APPLIANCE_CN)
STAGED_INTERCEPTION = _ca(INTERCEPTION_CN)


class _License:
    def has_feature(self, _feature) -> bool:
        return True


def _deps(monkeypatch, box, staged_appliance: str | None, staged_interception: str | None = None) -> None:
    monkeypatch.setattr(ds, "resolve_license_context", AsyncMock(return_value=_License()))
    monkeypatch.setattr(ds.policy_mod, "get_policy", AsyncMock(return_value={"version": 3}))
    monkeypatch.setattr(
        "sidecar.app.browser_catalog.deploy.desired_software",
        AsyncMock(return_value={"browsers": [], "available": []}),
    )
    monkeypatch.setattr(
        "sidecar.app.certificates.load_trust_material",
        lambda: {
            "ca_fingerprint": "AA",
            "ca_cert_pem": LIVE_APPLIANCE,
            "interception_ca_pem": LIVE_INTERCEPTION,
        },
    )
    monkeypatch.setattr(
        "sidecar.app.certificates.staged_ca_for_agents",
        AsyncMock(return_value=staged_appliance),
    )
    monkeypatch.setattr(
        "sidecar.app.certificates.staged_interception_ca_for_agents",
        AsyncMock(return_value=staged_interception),
    )
    monkeypatch.setattr("sidecar.app.rbi_pending.peek_rbi_launch", AsyncMock(return_value=None))
    monkeypatch.setattr("sidecar.app.database.redis_client", None)
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: None)
    getter = AsyncMock(side_effect=box) if isinstance(box, Exception) else AsyncMock(return_value=box)
    monkeypatch.setattr("sidecar.app.licensing.identity.get_box_identity", getter)


@pytest.mark.asyncio
async def test_dual_stage_publishes_both_next_cas(monkeypatch) -> None:
    """Acceptance 3: staging covers both interception and control-plane CAs."""
    box = _box()
    _deps(monkeypatch, box, STAGED_APPLIANCE, STAGED_INTERCEPTION)
    body = await ds.build_desired_state("global", "dev-1")
    trust = body["trust"]
    assert trust["ca_cert_pem"] == LIVE_APPLIANCE
    assert trust.get("interception_ca_pem") == LIVE_INTERCEPTION
    nxt = trust["next_ca"]
    assert nxt["ca_cert_pem"] == STAGED_APPLIANCE
    assert nxt["interception_ca_pem"] == STAGED_INTERCEPTION
    assert nxt["ca_sha256"] == _sha(STAGED_APPLIANCE)
    # Same staging channel (swg-agent-trust-next-v1 legacy + v2 with F-115 freshness).
    _verify(box, sw.trust_next_message(STAGED_APPLIANCE, STAGED_INTERCEPTION), nxt["signature"])
    _verify(
        box,
        sw.trust_next_message_v2(
            STAGED_APPLIANCE,
            STAGED_INTERCEPTION,
            counter=nxt.get("counter"),
            issued_at=nxt.get("issued_at"),
        ),
        nxt["signature_v2"],
    )


@pytest.mark.asyncio
async def test_live_trust_signs_appliance_and_interception(monkeypatch) -> None:
    box = _box()
    _deps(monkeypatch, box, None, None)
    body = await ds.build_desired_state("global", "dev-1")
    trust = body["trust"]
    assert "next_ca" not in trust
    _verify(box, sw.trust_message(LIVE_APPLIANCE, LIVE_INTERCEPTION), trust["signature"])
    _verify(
        box,
        sw.trust_message_v2(
            LIVE_APPLIANCE,
            LIVE_INTERCEPTION,
            counter=trust.get("counter"),
            issued_at=trust.get("issued_at"),
        ),
        trust["signature_v2"],
    )


@pytest.mark.asyncio
async def test_legacy_single_ca_trust_message_unchanged(monkeypatch) -> None:
    """Boxes without a split still sign only ca_cert_pem (PF11 vector compatible)."""
    box = _box()
    monkeypatch.setattr(ds, "resolve_license_context", AsyncMock(return_value=_License()))
    monkeypatch.setattr(ds.policy_mod, "get_policy", AsyncMock(return_value={"version": 3}))
    monkeypatch.setattr(
        "sidecar.app.browser_catalog.deploy.desired_software",
        AsyncMock(return_value={"browsers": [], "available": []}),
    )
    monkeypatch.setattr(
        "sidecar.app.certificates.load_trust_material",
        lambda: {"ca_fingerprint": "AA", "ca_cert_pem": LIVE_APPLIANCE},
    )
    monkeypatch.setattr("sidecar.app.certificates.staged_ca_for_agents", AsyncMock(return_value=None))
    monkeypatch.setattr(
        "sidecar.app.certificates.staged_interception_ca_for_agents",
        AsyncMock(return_value=None),
    )
    monkeypatch.setattr("sidecar.app.rbi_pending.peek_rbi_launch", AsyncMock(return_value=None))
    monkeypatch.setattr("sidecar.app.database.redis_client", None)
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: None)
    monkeypatch.setattr("sidecar.app.licensing.identity.get_box_identity", AsyncMock(return_value=box))
    body = await ds.build_desired_state("global", "dev-1")
    trust = body["trust"]
    assert "interception_ca_pem" not in trust or not trust.get("interception_ca_pem")
    # F-115: legacy signature stays PF11-compatible; freshness lives on signature_v2.
    _verify(box, sw.trust_message(LIVE_APPLIANCE), trust["signature"])
    _verify(
        box,
        sw.trust_message_v2(
            LIVE_APPLIANCE,
            counter=trust.get("counter"),
            issued_at=trust.get("issued_at"),
        ),
        trust["signature_v2"],
    )
    assert sw.trust_message(LIVE_APPLIANCE) == sw.canonical_bytes(
        {"ca_cert_pem": LIVE_APPLIANCE, "kind": sw.TRUST_KIND}
    )


def test_trust_next_kind_unchanged() -> None:
    assert sw.TRUST_NEXT_KIND == "swg-agent-trust-next-v1"


def test_trust_next_message_extends_when_interception_present() -> None:
    only = sw.trust_next_message("P")
    both = sw.trust_next_message("P", "I")
    assert only != both
    assert b"swg-agent-trust-next-v1" in both
    assert b"interception_ca_pem" in both
