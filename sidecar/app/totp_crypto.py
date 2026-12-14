"""Encrypt TOTP secrets at rest (AES-GCM).

No dedicated ``.env`` key: the wrapping key is HKDF-SHA256 derived from the
appliance JWT private key already at ``JWT_PRIVATE_KEY_PATH`` (same material every
sidecar uses to mint console tokens). A Mongo dump alone cannot forge codes.

Storage format: ``enc:v1:`` + urlsafe-base64(nonce || ciphertext+tag).
Clear base32 secrets left by earlier builds are accepted on read and re-encrypted
on the next successful verification (migrate-on-first-use).
"""

from __future__ import annotations

import base64
import logging
import os
from functools import lru_cache
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import config

logger = logging.getLogger(__name__)

_PREFIX = "enc:v1:"
_NONCE_LEN = 12
_INFO = b"amastan-console-totp-secret-v1"
_SALT = b"amastan-totp-secret-hkdf-v1"


@lru_cache(maxsize=1)
def _aesgcm() -> AESGCM:
    key_path = Path(config.JWT_PRIVATE_KEY_PATH)
    if not key_path.is_absolute():
        key_path = Path(__file__).resolve().parents[2] / key_path
    ikm = key_path.read_bytes()
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_SALT,
        info=_INFO,
    ).derive(ikm)
    return AESGCM(key)


def encrypt_totp_secret(plain_b32: str) -> str:
    """Return an ``enc:v1:`` blob for a base32 TOTP secret."""
    secret = (plain_b32 or "").strip()
    if not secret:
        return ""
    if secret.startswith(_PREFIX):
        return secret
    nonce = os.urandom(_NONCE_LEN)
    ct = _aesgcm().encrypt(nonce, secret.encode("utf-8"), None)
    blob = base64.urlsafe_b64encode(nonce + ct).decode("ascii")
    return _PREFIX + blob


def decrypt_totp_secret(stored: str) -> str:
    """Decrypt an ``enc:v1:`` blob, or return a legacy clear secret unchanged."""
    raw = (stored or "").strip()
    if not raw:
        return ""
    if not raw.startswith(_PREFIX):
        return raw  # legacy clear; caller migrates on first use
    blob = base64.urlsafe_b64decode(raw[len(_PREFIX) :].encode("ascii"))
    if len(blob) <= _NONCE_LEN:
        raise ValueError("truncated TOTP secret blob")
    nonce, ct = blob[:_NONCE_LEN], blob[_NONCE_LEN:]
    return _aesgcm().decrypt(nonce, ct, None).decode("utf-8")


def is_encrypted(stored: str) -> bool:
    return (stored or "").startswith(_PREFIX)


def clear_key_cache() -> None:
    """Test helper: drop the cached AESGCM after JWT path changes."""
    _aesgcm.cache_clear()
