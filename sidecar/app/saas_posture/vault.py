"""Envelope-encrypted client certificate vault (no plaintext tokens in Mongo)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Default lab path under data dir (root-only in production compose).
DEFAULT_VAULT_DIR = Path(os.getenv("SAAS_POSTURE_VAULT_DIR") or "/tmp/swg-saas-posture-vault")
# Blob layout: 16-byte salt || Fernet token. Never join with b"|" — urandom salt
# can contain 0x7c and make load_client_material return None (flaky CI).
_BLOB_SALT_LEN = 16


def _master_key_material() -> bytes:
    raw = (os.getenv("SAAS_POSTURE_VAULT_MASTER") or "").strip()
    if raw:
        return raw.encode("utf-8")
    # Lab fallback — deterministic but not for production; honesty warns.
    return b"swg-saas-posture-lab-master-not-for-prod"


def _fernet(salt: bytes) -> Fernet:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=120_000,
    )
    key = base64.urlsafe_b64encode(kdf.derive(_master_key_material()))
    return Fernet(key)


def vault_dir() -> Path:
    p = Path(os.getenv("SAAS_POSTURE_VAULT_DIR") or str(DEFAULT_VAULT_DIR))
    p.mkdir(parents=True, exist_ok=True)
    return p


def store_client_cert(
    *,
    tenant_id: str,
    app_id: str,
    entra_tenant_id: str,
    cert_pem: bytes,
    key_pem: bytes,
) -> dict[str, Any]:
    """Encrypt cert+key to disk. Returns metadata only (no PEM)."""
    tid = (tenant_id or "global").strip() or "global"
    salt = os.urandom(16)
    f = _fernet(salt)
    payload = {
        "app_id": app_id,
        "entra_tenant_id": entra_tenant_id,
        "cert_pem_b64": base64.b64encode(cert_pem).decode("ascii"),
        "key_pem_b64": base64.b64encode(key_pem).decode("ascii"),
    }
    token = f.encrypt(json.dumps(payload).encode("utf-8"))
    path = vault_dir() / f"{tid}.blob"
    path.write_bytes(salt + token)
    try:
        path.chmod(0o600)
    except OSError:
        pass
    fp = hashlib.sha256(cert_pem).hexdigest()[:16]
    meta = {
        "tenant_id": tid,
        "app_id": app_id,
        "entra_tenant_id": entra_tenant_id,
        "cert_fingerprint16": fp,
        "vault_path": str(path),
        "has_private_key": True,
    }
    meta_path = vault_dir() / f"{tid}.meta.json"
    meta_path.write_text(json.dumps(meta), encoding="utf-8")
    try:
        meta_path.chmod(0o600)
    except OSError:
        pass
    return meta


def load_client_material(tenant_id: str) -> dict[str, Any] | None:
    """Decrypt cert+key. Never log returned PEMs."""
    tid = (tenant_id or "global").strip() or "global"
    path = vault_dir() / f"{tid}.blob"
    if not path.is_file():
        return None
    raw = path.read_bytes()
    if len(raw) <= _BLOB_SALT_LEN:
        return None
    salt_b, token = raw[:_BLOB_SALT_LEN], raw[_BLOB_SALT_LEN:]
    try:
        plain = _fernet(salt_b).decrypt(token)
    except InvalidToken:
        plain = None
        # Legacy: salt(16) + b"|" + token. Prefer fixed separator at offset 16 so a
        # 0x7c inside the salt does not truncate via split(b"|", 1).
        if len(raw) > _BLOB_SALT_LEN + 1 and raw[_BLOB_SALT_LEN : _BLOB_SALT_LEN + 1] == b"|":
            try:
                plain = _fernet(raw[:_BLOB_SALT_LEN]).decrypt(raw[_BLOB_SALT_LEN + 1 :])
            except InvalidToken:
                plain = None
        if plain is None:
            try:
                salt_legacy, token_legacy = raw.split(b"|", 1)
                plain = _fernet(salt_legacy).decrypt(token_legacy)
            except (ValueError, InvalidToken):
                return None
    data = json.loads(plain.decode("utf-8"))
    return {
        "app_id": data["app_id"],
        "entra_tenant_id": data["entra_tenant_id"],
        "cert_pem": base64.b64decode(data["cert_pem_b64"]),
        "key_pem": base64.b64decode(data["key_pem_b64"]),
    }


def load_meta(tenant_id: str) -> dict[str, Any] | None:
    tid = (tenant_id or "global").strip() or "global"
    meta_path = vault_dir() / f"{tid}.meta.json"
    if not meta_path.is_file():
        return None
    try:
        return json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def clear_vault(tenant_id: str) -> bool:
    tid = (tenant_id or "global").strip() or "global"
    removed = False
    for name in (f"{tid}.blob", f"{tid}.meta.json"):
        p = vault_dir() / name
        if p.is_file():
            p.unlink()
            removed = True
    return removed
