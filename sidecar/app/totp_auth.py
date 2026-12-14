"""RFC 6238 TOTP (stdlib only): enrolment secrets, verification, recovery codes."""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets
import struct
import time
import urllib.parse
from typing import Iterable

from .blocking_crypto import check_password, hash_password

logger = logging.getLogger(__name__)

_TOTP_PERIOD = 30
_TOTP_DIGITS = 6
_RECOVERY_COUNT = 10
# 16 base32 chars × 5 bits = 80 bits (shown as ABCD-EFGH-IJKL-MNOP).
_RECOVERY_BODY_LEN = 16


def generate_totp_secret() -> str:
    """Return a base32 secret suitable for otpauth:// URIs (20 bytes entropy)."""
    raw = secrets.token_bytes(20)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def otpauth_uri(*, secret: str, username: str, issuer: str = "Amastan AI-SWG") -> str:
    label = urllib.parse.quote(f"{issuer}:{username}", safe="")
    q = urllib.parse.urlencode(
        {
            "secret": secret,
            "issuer": issuer,
            "algorithm": "SHA1",
            "digits": str(_TOTP_DIGITS),
            "period": str(_TOTP_PERIOD),
        }
    )
    return f"otpauth://totp/{label}?{q}"


def _totp_key(secret_b32: str) -> bytes:
    pad = secret_b32.upper().strip()
    pad += "=" * (-len(pad) % 8)
    key = base64.b32decode(pad, casefold=True)
    if not key:
        raise ValueError("empty TOTP secret")
    return key


def hotp(key: bytes, counter: int, digits: int = _TOTP_DIGITS) -> str:
    """RFC 4226 HOTP (SHA-1)."""
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10**digits)).zfill(digits)


def totp_at(secret_b32: str, when: float | None = None) -> str:
    """RFC 6238 TOTP for Unix time WHEN (default now)."""
    t = time.time() if when is None else float(when)
    return hotp(_totp_key(secret_b32), int(t // _TOTP_PERIOD))


def verify_totp(secret_b32: str, code: str, *, when: float | None = None, window: int = 1) -> bool:
    """True when CODE matches the secret within ±WINDOW steps (default ±1)."""
    if not code or not str(code).isdigit() or len(str(code)) != _TOTP_DIGITS:
        return False
    t = time.time() if when is None else float(when)
    step = int(t // _TOTP_PERIOD)
    key = _totp_key(secret_b32)
    want = str(code).zfill(_TOTP_DIGITS)
    for delta in range(-window, window + 1):
        if secrets.compare_digest(hotp(key, step + delta), want):
            return True
    return False


def totp_time_step(when: float | None = None) -> int:
    t = time.time() if when is None else float(when)
    return int(t // _TOTP_PERIOD)


async def hash_recovery_codes(codes: Iterable[str]) -> list[str]:
    """Hash recovery codes for storage (bcrypt, same helper as passwords)."""
    out: list[str] = []
    for c in codes:
        out.append(await hash_password(_normalize_recovery(str(c))))
    return out


def _normalize_recovery(code: str) -> str:
    return (code or "").replace("-", "").replace(" ", "").strip().upper()


def generate_recovery_codes() -> list[str]:
    """Ten single-use recovery codes (≥80 bits each), shown once at enrolment.

    Format: 16 Crockford-ish base32 characters in groups of four (ABCD-EFGH-IJKL-MNOP).
    """
    # base32 alphabet without padding; 16 chars × 5 bits = 80 bits.
    out: list[str] = []
    for _ in range(_RECOVERY_COUNT):
        raw = secrets.token_bytes(10)  # 80 bits
        body = base64.b32encode(raw).decode("ascii").rstrip("=")[:_RECOVERY_BODY_LEN]
        grouped = "-".join(body[i : i + 4] for i in range(0, len(body), 4))
        out.append(grouped)
    return out


async def verify_recovery_code(stored_hashes: list[str] | None, code: str) -> int | None:
    """Return index of the matched hash, or None (non-atomic; prefer ``consume_recovery_code``)."""
    if not stored_hashes or not code:
        return None
    want = _normalize_recovery(code)
    for i, ph in enumerate(stored_hashes):
        if ph and await check_password(want, ph):
            return i
    return None


async def consume_recovery_code(username: str, code: str) -> bool:
    """Atomically claim one recovery code for ``username``. True when this caller won the race."""
    from . import database

    want = _normalize_recovery(code)
    if not want or not username:
        return False
    user = await database.admin_users_collection.find_one({"username": username})
    if not user:
        return False
    hashes = list(user.get("totp_recovery_hashes") or [])
    matched: str | None = None
    for ph in hashes:
        if ph and await check_password(want, ph):
            matched = ph
            break
    if not matched:
        return False
    result = await database.admin_users_collection.update_one(
        {"username": username, "totp_recovery_hashes": matched},
        {"$pull": {"totp_recovery_hashes": matched}},
    )
    modified = int(getattr(result, "modified_count", 0) or 0)
    return modified == 1
