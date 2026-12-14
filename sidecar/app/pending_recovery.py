"""Same-session encrypted store for console recovery codes (F-152).

Codes are encrypted with the existing TOTP wrapping key in ``totp_crypto``
(AES-GCM derived via HKDF from ``JWT_PRIVATE_KEY_PATH``) and bound to an
admin session id in Redis for at most ten minutes. Plaintext codes are never
logged.
"""

from __future__ import annotations

import json
import logging

from . import database
from .admin_session import MUST_ACKNOWLEDGE_RECOVERY_SECONDS
from .totp_crypto import decrypt_totp_secret, encrypt_totp_secret

logger = logging.getLogger(__name__)

_PREFIX = "swg:pending_recovery:"
# Same ceiling as must-acknowledge session TTL (≤ 10 minutes).
_TTL_SECONDS = min(600, int(MUST_ACKNOWLEDGE_RECOVERY_SECONDS))


def _key(session_id: str) -> str:
    return f"{_PREFIX}{(session_id or '').strip()}"


def _decode_redis(raw) -> str:
    if raw is None:
        return ""
    if isinstance(raw, (bytes, bytearray)):
        return raw.decode("utf-8", errors="strict")
    return str(raw)


async def store_pending_recovery(session_id: str, codes: list[str]) -> None:
    """Encrypt and store recovery codes for ``session_id`` (≤ 10 minutes)."""
    sid = (session_id or "").strip()
    if not sid:
        raise ValueError("session_id required")
    clean = [str(c).strip() for c in (codes or []) if str(c).strip()]
    if not clean:
        raise ValueError("recovery codes required")
    if database.redis_client is None:
        raise RuntimeError("Session store temporarily unavailable")
    blob = encrypt_totp_secret(json.dumps(clean, separators=(",", ":")))
    await database.redis_client.setex(_key(sid), _TTL_SECONDS, blob)


async def get_pending_recovery(session_id: str) -> list[str] | None:
    """Return plaintext codes for this session, or ``None`` if missing/expired."""
    sid = (session_id or "").strip()
    if not sid or database.redis_client is None:
        return None
    raw = await database.redis_client.get(_key(sid))
    blob = _decode_redis(raw)
    if not blob:
        return None
    try:
        plain = decrypt_totp_secret(blob)
        parsed = json.loads(plain)
    except Exception:
        logger.warning("pending recovery decrypt failed for session", exc_info=True)
        return None
    if not isinstance(parsed, list):
        return None
    out = [str(c).strip() for c in parsed if str(c).strip()]
    return out or None


async def delete_pending_recovery(session_id: str) -> None:
    """Drop any pending codes for ``session_id`` (acknowledge / reissue)."""
    sid = (session_id or "").strip()
    if not sid or database.redis_client is None:
        return
    try:
        await database.redis_client.delete(_key(sid))
    except Exception:
        logger.warning("pending recovery delete failed", exc_info=True)
