"""W2-PF11 round 3 (re-review P3): _require_private_key(..., not_this=) compares keys, not bytes.

A PKCS#1 re-encoding of the CA key (TraditionalOpenSSL) must be refused even when the PEM
bytes differ from the live PKCS#8 ca.key. A blob that does not load as a private key is refused.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import load_pem_private_key

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))
sys.path.insert(0, str(Path(__file__).parent))

from certmgmt import ca_lifecycle  # noqa: E402
from certmgmt.ca_store import fingerprint_sha256, load_pem_cert  # noqa: E402
from test_certmgmt_ca_activation_followers import Box  # noqa: E402


def _pkcs1(pem: bytes) -> bytes:
    key = load_pem_private_key(pem, password=None)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )


def test_pkcs1_reencode_of_ca_key_is_refused() -> None:
    from certmgmt.crypto import generate_ca_pem

    _crt, key = generate_ca_pem(common_name="K", valid_days=30, key_size=2048)
    ca_pem = key.encode() if isinstance(key, str) else key
    other = _pkcs1(ca_pem)
    assert other != ca_pem.strip() and other.strip() != ca_pem.strip()
    with pytest.raises(ca_lifecycle.UnsafeSourceError) as err:
        ca_lifecycle._require_private_key(other, "probe", not_this=ca_pem)
    assert "CA private key" in str(err.value)


def test_unparseable_key_is_refused() -> None:
    junk = b"-----BEGIN PRIVATE KEY-----\nnot-a-key\n-----END PRIVATE KEY-----\n"
    with pytest.raises(ca_lifecycle.UnsafeSourceError):
        ca_lifecycle._require_private_key(junk, "probe")


def test_envoy_sync_refuses_pkcs1_ca_key_as_server_key(tmp_path: Path) -> None:
    box = Box(tmp_path)
    pkcs1 = _pkcs1(box.key.read_bytes())
    (box.certs / "server.key").write_bytes(pkcs1)
    os_chmod = __import__("os").chmod
    os_chmod(box.certs / "server.key", 0o640)
    with pytest.raises(ca_lifecycle.UnsafeSourceError):
        ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
    assert fingerprint_sha256(load_pem_cert(box.crt)) != box.new_fp
    assert ca_lifecycle.rotation_state(box.crt)["status"] == "pending_confirm"
    envoy_key = (box.certs / "envoy" / "server.key").read_bytes()
    assert envoy_key != pkcs1
    assert load_pem_private_key(envoy_key, password=None).public_key().public_numbers() != (
        load_pem_private_key(box.key.read_bytes(), password=None).public_key().public_numbers()
    )


def test_distinct_leaf_key_still_accepted() -> None:
    from certmgmt.crypto import generate_ca_pem, issue_leaf_pem

    crt, key = generate_ca_pem(common_name="CA", valid_days=30, key_size=2048)
    ca_path = Path("/tmp")  # unused; issue_leaf_pem takes Path
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        base = Path(d)
        (base / "ca.crt").write_text(crt)
        (base / "ca.key").write_text(key)
        _leaf, leaf_key = issue_leaf_pem("leaf", base / "ca.crt", base / "ca.key", validity_days=30)
        out = ca_lifecycle._require_private_key(
            leaf_key.encode() if isinstance(leaf_key, str) else leaf_key,
            "leaf",
            not_this=key.encode() if isinstance(key, str) else key,
        )
        assert b"PRIVATE KEY" in out or b"RSA PRIVATE KEY" in out
