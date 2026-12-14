"""W2-PF11 round 3 (re-review P3): _require_certificates accepts only PEM CERTIFICATE blocks.

After removing those blocks, only whitespace may remain. Lower-case armour, text or DER
between or after blocks, and an appended private key are refused — no case-sensitive needle.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))
sys.path.insert(0, str(Path(__file__).parent))

from certmgmt import ca_lifecycle  # noqa: E402
from certmgmt.ca_store import fingerprint_sha256, load_pem_cert  # noqa: E402
from certmgmt.crypto import generate_ca_pem  # noqa: E402
from test_certmgmt_ca_activation_followers import Box  # noqa: E402


def _cert_pem() -> bytes:
    pem, _key = generate_ca_pem(common_name="Probe CA", valid_days=30, key_size=2048)
    return pem.encode() if isinstance(pem, str) else pem


def test_lowercase_private_key_armour_beside_cert_is_refused() -> None:
    cert = _cert_pem()
    # Re-review probe: case-sensitive "PRIVATE KEY" needle missed this.
    tainted = cert + b"\n-----begin private key-----\nYQ==\n-----end private key-----\n"
    with pytest.raises(ca_lifecycle.UnsafeSourceError):
        ca_lifecycle._require_certificates(tainted, "probe")


def test_text_after_certificate_blocks_is_refused() -> None:
    cert = _cert_pem()
    with pytest.raises(ca_lifecycle.UnsafeSourceError):
        ca_lifecycle._require_certificates(cert + b"\nnot-a-pem-trailer\n", "probe")


def test_der_between_certificate_blocks_is_refused() -> None:
    cert = _cert_pem()
    derish = b"\x30\x82\x01\x0a\x02\x82\x01\x01"  # not PEM
    with pytest.raises(ca_lifecycle.UnsafeSourceError):
        ca_lifecycle._require_certificates(cert + derish + cert, "probe")


def test_appended_private_key_pem_is_refused() -> None:
    cert = _cert_pem()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    with pytest.raises(ca_lifecycle.UnsafeSourceError):
        ca_lifecycle._require_certificates(cert + key_pem, "probe")


def test_whitespace_between_and_around_certs_is_ok() -> None:
    cert = _cert_pem()
    ok = b"\n\n" + cert + b"\n  \n" + cert + b"\n"
    assert ca_lifecycle._require_certificates(ok, "probe") == ok


def test_sync_public_refuses_lowercase_key_trailer(tmp_path: Path) -> None:
    box = Box(tmp_path)
    server = box.certs / "server.crt"
    server.write_bytes(
        server.read_bytes() + b"\n-----begin private key-----\nYQ==\n-----end private key-----\n"
    )
    with pytest.raises(ca_lifecycle.UnsafeSourceError):
        ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
    assert fingerprint_sha256(load_pem_cert(box.crt)) != box.new_fp
    assert ca_lifecycle.rotation_state(box.crt)["status"] == "pending_confirm"
    for p in box.public.iterdir():
        if p.is_file() and not p.is_symlink():
            assert b"private key" not in p.read_bytes().lower() or b"begin certificate" in p.read_bytes().lower()
            # public copy must not have gained the lowercase key armour from the tainted source
            assert b"-----begin private key-----" not in p.read_bytes()
