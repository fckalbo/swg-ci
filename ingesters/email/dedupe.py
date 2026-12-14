"""Message deduplication via Redis SET NX (separate DB for ephemeral keys)."""

from __future__ import annotations

import email
import hashlib
import logging
from email import policy

from redis.asyncio import Redis

from settings import DEDUPE_REDIS_DB, DEDUPE_TTL_SEC, redis_connection_kwargs

logger = logging.getLogger(__name__)

_DEDUPE_PREFIX = "swg:email:dedupe:"


def dedupe_hash_from_eml(raw: bytes) -> str | None:
    """SHA-256(Message-ID + Date) when Message-ID is present."""
    try:
        msg = email.message_from_bytes(raw, policy=policy.default)
    except Exception:
        return None
    message_id = (msg.get("Message-ID") or "").strip()
    if not message_id:
        return None
    date_hdr = (msg.get("Date") or "").strip()
    digest = hashlib.sha256(f"{message_id}|{date_hdr}".encode("utf-8", errors="replace")).hexdigest()
    return digest


async def open_dedupe_redis() -> Redis:
    return Redis(**redis_connection_kwargs(db=DEDUPE_REDIS_DB))


async def claim_message(*, redis: Redis, digest: str) -> bool:
    """Return True when this digest is new (SET NX succeeded)."""
    key = f"{_DEDUPE_PREFIX}{digest}"
    claimed = await redis.set(key, "1", nx=True, ex=DEDUPE_TTL_SEC)
    return bool(claimed)


async def release_dedupe_claim(*, redis: Redis, digest: str) -> None:
    """Drop dedupe lock so a stranded inbox file can be re-enqueued."""
    key = f"{_DEDUPE_PREFIX}{digest}"
    await redis.delete(key)
