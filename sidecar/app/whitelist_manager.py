"""
Bulk whitelist loading (Tranco CSV / text uploads) into Redis.

Redis remains the authoritative set ``tenant:{id}:swg:whitelist``. Callers must
invoke ``whitelist_local.refresh_tenant_from_redis`` + ``publish_reload`` on
the sidecar that performed the write so local memory and peer replicas converge.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Iterable

import httpx

from . import database
from .async_runtime import decode_tranco_zip, run_blocking
from .auth import get_tenant_key

logger = logging.getLogger(__name__)

# Last Tranco sync result (added / removed / tranco size) for the job status shown in the Admin UI.
LAST_TRANCO_STATS: dict[str, int] = {}

MAX_HTTP_DOWNLOAD_BYTES = 10 * 1024 * 1024


async def fetch_url_bytes_capped(
    client: httpx.AsyncClient,
    url: str,
    *,
    max_bytes: int = MAX_HTTP_DOWNLOAD_BYTES,
) -> bytes:
    """Stream-download ``url`` with a hard byte cap (OOM guard)."""
    chunks: list[bytes] = []
    nbytes = 0
    truncated = False
    async with client.stream("GET", url, follow_redirects=True) as response:
        response.raise_for_status()
        async for chunk in response.aiter_bytes():
            if not chunk:
                continue
            remain = max_bytes - nbytes
            if remain <= 0:
                truncated = True
                break
            if len(chunk) > remain:
                chunks.append(chunk[:remain])
                nbytes += remain
                truncated = True
                break
            chunks.append(chunk)
            nbytes += len(chunk)
    if truncated:
        logger.warning(
            "Download truncated at %d bytes for URL: %s",
            max_bytes,
            url,
        )
    return b"".join(chunks)


def parse_domain_line(line: str) -> str | None:
    """Parse one line from Tranco CSV ``rank,domain``, plain domain lists, or ``#`` comments."""
    s = (line or "").strip()
    if not s or s.startswith("#"):
        return None
    if "," in s:
        host = s.rsplit(",", 1)[-1].strip().lower()
    else:
        host = s.lower()
    if not host or "*" in host or "/" in host or " " in host:
        return None
    if len(host) > 253:
        return None
    return host


def parse_hosts_line(line: str) -> str | None:
    """Parse ``/etc/hosts`` style lines (``0.0.0.0 evil.com``) into a domain."""
    s = (line or "").strip()
    if not s or s.startswith("#"):
        return None
    parts = s.split()
    if len(parts) < 2:
        return None
    host = parts[1].split("#", 1)[0].strip()
    if host.lower() in ("localhost", "localhost.localdomain"):
        return None
    return parse_domain_line(host)


async def fetch_tranco_text(
    client: httpx.AsyncClient,
    url: str,
    *,
    max_bytes: int = MAX_HTTP_DOWNLOAD_BYTES,
) -> str:
    """Download list body; supports optional ``.zip`` (first ``*.csv`` inside)."""
    raw_bytes = await fetch_url_bytes_capped(client, url, max_bytes=max_bytes)
    path = url.split("?", 1)[0].lower()
    if path.endswith(".zip"):
        return await run_blocking(decode_tranco_zip, raw_bytes)
    return raw_bytes.decode("utf-8", errors="replace")


async def download_tranco_domains(
    *,
    client: httpx.AsyncClient,
    url: str,
    max_domains: int,
    max_bytes: int = MAX_HTTP_DOWNLOAD_BYTES,
) -> list[str]:
    """
    Download Tranco (or compatible) list and return up to ``max_domains`` hostnames.

    Intended to be called from background jobs; loads full CSV text once then parses.
    """
    text = await fetch_tranco_text(client, url, max_bytes=max_bytes)
    out: list[str] = []
    for line in text.splitlines():
        if len(out) >= max_domains:
            break
        d = parse_domain_line(line)
        if d:
            out.append(d)
    return out


def _wl_keys(tid: str) -> tuple[str, str, str]:
    """(allow list, your own entries, last Tranco download) — one list for classify, provenance beside it."""
    return (
        get_tenant_key("swg:whitelist", tenant_id=tid),
        get_tenant_key("swg:whitelist:manual", tenant_id=tid),
        get_tenant_key("swg:whitelist:tranco", tenant_id=tid),
    )


async def note_manual_whitelist(tenant_id: str, *, add: Iterable[str] = (), remove: Iterable[str] = ()) -> None:
    """Record admin-made allow-list changes so feeds and Tranco refreshes never override them."""
    r = database.redis_client
    if r is None:
        return
    _, manual_key, _ = _wl_keys((tenant_id or "global").strip() or "global")
    add, remove = [d for d in add if d], [d for d in remove if d]
    if add:
        await r.sadd(manual_key, *add)
    if remove:
        await r.srem(manual_key, *remove)


async def merge_domain_lines_into_redis(
    tenant_id: str,
    lines: Iterable[str],
    *,
    replace: bool,
    batch_size: int = 2000,
    manual: bool = True,
) -> int:
    """
    Write domains parsed from ``lines`` into Redis via ``SADD`` (and optional ``DEL``).
    ``manual`` (default) records them as the admin's own entries (file upload).

    Returns the number of non-empty parsed domain strings submitted to ``SADD``
    (Redis dedupes members of the set).
    """
    tid = (tenant_id or "global").strip() or "global"
    key, manual_key, tranco_key = _wl_keys(tid)
    r = database.redis_client
    if r is None:
        raise RuntimeError("Redis client not initialized")

    if replace:
        await r.delete(key, manual_key, tranco_key)

    total_processed = 0
    batch: list[str] = []

    async def _write(items: list[str]) -> None:
        await r.sadd(key, *items)
        if manual:
            await r.sadd(manual_key, *items)

    for line in lines:
        d = parse_domain_line(line)
        if not d:
            continue
        batch.append(d)
        if len(batch) >= batch_size:
            await _write(batch)
            total_processed += len(batch)
            batch.clear()
            await asyncio.sleep(0)
    if batch:
        await _write(batch)
        total_processed += len(batch)
    return total_processed


async def merge_domains_into_redis(
    tenant_id: str,
    domains: list[str],
    *,
    replace: bool,
    batch_size: int = 2000,
) -> int:
    """Convenience wrapper: normalize and ``SADD`` a list of hostnames."""
    lines = [d.strip() for d in domains if d.strip()]
    return await merge_domain_lines_into_redis(tenant_id, lines, replace=replace, batch_size=batch_size, manual=False)


async def merge_domains_into_blocklist_redis(
    tenant_id: str,
    domains: list[str],
    *,
    replace: bool = False,
    batch_size: int = 2000,
) -> int:
    """``SADD`` hostnames into the tenant blocklist set (merge by default).

    Skips domains already on the tenant whitelist so Tranco/allowlist imports
    cannot re-pollute the blocklist (blocklist wins over whitelist at classify).
    """
    tid = (tenant_id or "global").strip() or "global"
    key = get_tenant_key("swg:blocklist", tenant_id=tid)
    # Skip only domains the admin allowed themselves — not the Tranco popularity list, or ad/malware
    # domains that happen to be popular (e.g. doubleclick.net) would never be blocked.
    wl_key = _wl_keys(tid)[1]
    r = database.redis_client
    if r is None:
        raise RuntimeError("Redis client not initialized")

    if replace:
        await r.delete(key)

    total_processed = 0
    skipped_whitelisted = 0
    batch: list[str] = []

    async def _flush(batch_domains: list[str]) -> None:
        nonlocal total_processed, skipped_whitelisted
        if not batch_domains:
            return
        # Pipeline SISMEMBER against whitelist, keep only non-members.
        pipe = r.pipeline(transaction=False)
        for d in batch_domains:
            pipe.sismember(wl_key, d)
        flags = await pipe.execute()
        to_add = [d for d, hit in zip(batch_domains, flags) if not hit]
        skipped_whitelisted += len(batch_domains) - len(to_add)
        if to_add:
            await r.sadd(key, *to_add)
            total_processed += len(to_add)

    for raw in domains:
        d = parse_domain_line(raw.strip()) if raw.strip() else None
        if not d:
            continue
        batch.append(d)
        if len(batch) >= batch_size:
            await _flush(batch)
            batch.clear()
            await asyncio.sleep(0)
    await _flush(batch)
    if skipped_whitelisted:
        logger.info(
            "Blocklist merge skipped %s domains already on whitelist (tenant=%s)",
            skipped_whitelisted,
            tid,
        )
    # No post-merge SDIFF: it deleted the admin's OWN blocklist entries whenever the same domain was on
    # the (Tranco-sized) allow list. Blocklist already wins over the allow list at classify.
    return total_processed


async def run_tranco_refresh_to_redis(
    *,
    tenant_id: str,
    url: str,
    max_domains: int,
    client: httpx.AsyncClient,
    max_bytes: int = MAX_HTTP_DOWNLOAD_BYTES,
) -> int:
    """
    High-level Tranco job: download → parse → merge (merge mode, never replace).

    Callers should then run ``whitelist_local.refresh_tenant_from_redis`` and
    ``whitelist_local.publish_reload`` for the same ``tenant_id``.
    """
    domains = await download_tranco_domains(
        client=client,
        url=url,
        max_domains=max_domains,
        max_bytes=max_bytes,
    )
    stats = await sync_tranco_into_whitelist(tenant_id, domains)
    LAST_TRANCO_STATS.clear()
    LAST_TRANCO_STATS.update(stats)
    return stats["added"]


async def sync_tranco_into_whitelist(tenant_id: str, domains: list[str]) -> dict[str, int]:
    """Merge a Tranco download into the allow list, keeping the admin's own entries.

    Replaces only the Tranco portion: domains that dropped out of the new download are removed unless
    the admin added them. The first refresh (no previous download recorded) removes nothing.
    """
    tid = (tenant_id or "global").strip() or "global"
    key, manual_key, tranco_key = _wl_keys(tid)
    r = database.redis_client
    if r is None:
        raise RuntimeError("Redis client not initialized")
    new_key = f"{tranco_key}:new"
    await r.delete(new_key)
    batch: list[str] = []
    seen = 0
    for raw in domains:
        d = parse_domain_line(raw.strip()) if raw and raw.strip() else None
        if not d:
            continue
        batch.append(d)
        seen += 1
        if len(batch) >= 5000:
            await r.sadd(new_key, *batch)
            batch.clear()
            await asyncio.sleep(0)
    if batch:
        await r.sadd(new_key, *batch)
    if seen == 0:
        await r.delete(new_key)
        return {"added": 0, "removed": 0, "tranco": 0}
    removed = 0
    if await r.exists(tranco_key):
        stale_key = f"{tranco_key}:stale"
        await r.sdiffstore(stale_key, tranco_key, new_key, manual_key)
        cursor = 0
        while True:
            cursor, members = await r.sscan(stale_key, cursor=cursor, count=5000)
            if members:
                removed += int(await r.srem(key, *members) or 0)
            if cursor == 0:
                break
        await r.delete(stale_key)
    before = int(await r.scard(key) or 0)
    await r.sunionstore(key, key, new_key)
    added = int(await r.scard(key) or 0) - before
    await r.rename(new_key, tranco_key)
    logger.info("Tranco sync tenant=%s: +%s new, -%s dropped out of Tranco (own entries kept)", tid, added, removed)
    return {"added": added, "removed": removed, "tranco": seen}


async def run_tranco_refresh_to_blocklist_redis(
    *,
    tenant_id: str,
    url: str,
    max_domains: int,
    client: httpx.AsyncClient,
    max_bytes: int = MAX_HTTP_DOWNLOAD_BYTES,
) -> int:
    """Download Tranco CSV and merge domains into the tenant blocklist set (never replace)."""
    domains = await download_tranco_domains(
        client=client,
        url=url,
        max_domains=max_domains,
        max_bytes=max_bytes,
    )
    return await merge_domains_into_blocklist_redis(tenant_id, domains, replace=False, batch_size=2000)
