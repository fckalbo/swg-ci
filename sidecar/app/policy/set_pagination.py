"""Paginate large Redis sets without SMEMBERS (avoids OOM on Tranco-scale whitelists)."""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

# Above this SCARD, unpaginated SMEMBERS is forbidden; UI should use search (q=).
LARGE_SET_SCARD_HINT = 50_000
_SSCAN_COUNT = 500


def _decode_member(raw: Any) -> str:
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return str(raw)


async def paginate_redis_set(
    redis_client: Any,
    key: str,
    *,
    page: int,
    page_size: int,
    q: str = "",
) -> tuple[list[str], int, bool]:
    """Return ``(domains_page, total, large_set)`` using SCARD + SSCAN.

    - Without ``q``: walks the set in Redis order (page slice only; not globally sorted).
      Returned rows are sorted alphabetically within the page for stable UI display.
    - With ``q``: scans the full set (substring match); can be slow on million-member sets.
    """
    total = int(await redis_client.scard(key))
    if total == 0:
        return [], 0, False

    large = total >= LARGE_SET_SCARD_HINT
    page = max(1, page)
    qn = (q or "").strip().lower()
    start = (page - 1) * page_size

    if qn:
        matches: list[str] = []
        cursor = 0
        while True:
            cursor, batch = await redis_client.sscan(key, cursor=cursor, count=_SSCAN_COUNT)
            for raw in batch:
                d = _decode_member(raw)
                if qn in d.lower():
                    matches.append(d)
            if cursor == 0:
                break
        matches.sort()
        total_match = len(matches)
        return matches[start : start + page_size], total_match, large

    # No filter: skip to page offset via SSCAN (O(page) chunks, no full materialization).
    collected: list[str] = []
    cursor = 0
    idx = 0
    end = start + page_size
    while len(collected) < page_size:
        cursor, batch = await redis_client.sscan(key, cursor=cursor, count=max(page_size * 2, _SSCAN_COUNT))
        if not batch and cursor == 0:
            break
        for raw in batch:
            if start <= idx < end:
                collected.append(_decode_member(raw))
            idx += 1
            if len(collected) >= page_size:
                break
        if cursor == 0:
            break
    collected.sort()
    return collected, total, large


async def paginate_redis_hash(
    redis_client: Any,
    key: str,
    *,
    page: int,
    page_size: int,
    q: str = "",
) -> tuple[dict[str, str], int]:
    """Return ``(fields_page, total)`` using HLEN + HSCAN without HGETALL."""
    total = int(await redis_client.hlen(key))
    if total == 0:
        return {}, 0

    page = max(1, page)
    qn = (q or "").strip().lower()
    start = (page - 1) * page_size

    if qn:
        matches: list[tuple[str, str]] = []
        cursor = 0
        while True:
            cursor, batch = await redis_client.hscan(key, cursor=cursor, count=_SSCAN_COUNT)
            for raw_k, raw_v in batch.items():
                k = _decode_member(raw_k)
                v = _decode_member(raw_v)
                if qn in k.lower() or qn in v.lower():
                    matches.append((k, v))
            if cursor == 0:
                break
        matches.sort(key=lambda kv: kv[0])
        page_items = matches[start : start + page_size]
        return dict(page_items), len(matches)

    collected: dict[str, str] = {}
    cursor = 0
    idx = 0
    end = start + page_size
    while len(collected) < page_size:
        cursor, batch = await redis_client.hscan(key, cursor=cursor, count=max(page_size * 2, _SSCAN_COUNT))
        if not batch and cursor == 0:
            break
        for raw_k, raw_v in batch.items():
            if start <= idx < end:
                collected[_decode_member(raw_k)] = _decode_member(raw_v)
            idx += 1
            if len(collected) >= page_size:
                break
        if cursor == 0:
            break
    return collected, total
