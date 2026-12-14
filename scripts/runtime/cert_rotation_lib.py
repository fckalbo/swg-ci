"""
Shared helpers for TLS certificate rotation (used by cert_rotation_daemon and tests).
"""

from __future__ import annotations

import datetime as dt
import shutil
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def load_first_leaf_cert(cert_path: Path) -> x509.Certificate:
    data = cert_path.read_bytes()
    for pem in _iter_pem_blocks(data):
        try:
            return x509.load_pem_x509_certificate(pem)
        except ValueError:
            continue
    raise ValueError(f"No valid PEM certificate in {cert_path}")


def _iter_pem_blocks(data: bytes) -> list[bytes]:
    """Split concatenated PEM certs into individual PEM byte strings."""
    text = data.decode("utf-8", errors="replace")
    parts: list[bytes] = []
    begin = "-----BEGIN CERTIFICATE-----"
    end = "-----END CERTIFICATE-----"
    pos = 0
    while True:
        i = text.find(begin, pos)
        if i < 0:
            break
        j = text.find(end, i)
        if j < 0:
            break
        j += len(end)
        chunk = text[i:j].strip().encode("ascii", errors="replace")
        parts.append(chunk)
        pos = j
    return parts


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def certificate_not_after_utc(cert: x509.Certificate) -> dt.datetime:
    """Return notAfter in UTC (cryptography may expose naive UTC or tz-aware)."""
    na = getattr(cert, "not_valid_after_utc", None)
    if na is not None:
        return na
    naive = cert.not_valid_after
    if naive.tzinfo is None:
        return naive.replace(tzinfo=dt.timezone.utc)
    return naive


def days_to_expiry(not_after: dt.datetime, now: dt.datetime | None = None) -> float:
    """Whole-day style floor is not required; use fractional days for metrics."""
    if now is None:
        now = utc_now()
    if not_after.tzinfo is None:
        not_after = not_after.replace(tzinfo=dt.timezone.utc)
    delta = not_after - now
    return delta.total_seconds() / 86400.0


def primary_identity_dns(cert: x509.Certificate) -> str:
    """First DNS SAN if present, else CN (string)."""
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        for name in ext.value:
            if isinstance(name, x509.DNSName):
                return str(name.value).lower()
    except x509.ExtensionNotFound:
        pass
    for attr in cert.subject:
        if attr.oid == NameOID.COMMON_NAME:
            return str(attr.value).lower()
    raise ValueError("Certificate has no DNS SAN and no CN")


def load_private_key_pem(key_path: Path):
    data = key_path.read_bytes()
    return serialization.load_pem_private_key(data, password=None)


def assert_public_key_matches_cert(key_path: Path, cert: x509.Certificate) -> None:
    key = load_private_key_pem(key_path)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("Expected RSA private key")
    if key.public_key().public_numbers() != cert.public_key().public_numbers():
        raise ValueError("Private key does not match certificate public key")


def validate_new_leaf(
    old_leaf: x509.Certificate,
    new_leaf: x509.Certificate,
    new_key_path: Path,
    ca_cert_path: Path,
    *,
    require_same_identity: bool = True,
) -> None:
    assert_public_key_matches_cert(new_key_path, new_leaf)
    if require_same_identity:
        old_id = primary_identity_dns(old_leaf)
        new_id = primary_identity_dns(new_leaf)
        if old_id != new_id:
            raise ValueError(f"Identity mismatch: old {old_id!r} vs new {new_id!r}")
    ca = load_first_leaf_cert(ca_cert_path)
    if new_leaf.issuer != ca.subject:
        raise ValueError("New leaf issuer does not match CA subject")


def ensure_rotate_dirs(target_cert: Path) -> tuple[Path, Path]:
    """Return (rotate_root, backup_dir)."""
    root = target_cert.parent / ".rotate"
    backup = root / "backup"
    root.mkdir(parents=True, exist_ok=True)
    backup.mkdir(parents=True, exist_ok=True)
    return root, backup


def backup_pair(
    target_cert: Path,
    target_key: Path,
    backup_dir: Path,
    tag: str,
) -> tuple[Path, Path]:
    sub = backup_dir / tag
    sub.mkdir(parents=True, exist_ok=True)
    bc = sub / "server.crt"
    bk = sub / "server.key"
    shutil.copy2(target_cert, bc)
    shutil.copy2(target_key, bk)
    return bc, bk


def restore_pair(
    backup_cert: Path,
    backup_key: Path,
    target_cert: Path,
    target_key: Path,
) -> None:
    shutil.copy2(backup_cert, target_cert)
    shutil.copy2(backup_key, target_key)


def atomic_replace(src: Path, dst: Path) -> None:
    """Rename src over dst (atomic on same filesystem)."""
    src.replace(dst)
