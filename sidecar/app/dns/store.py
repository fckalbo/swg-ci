"""Custom denylist file + Redis index for DNS blocks."""

from __future__ import annotations

import asyncio
import logging
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .. import config, database
from ..redis_call import redis_call_or_none

logger = logging.getLogger(__name__)

_REDIS_PREFIX = "dns:block:"
_REDIS_META = "dns:block:meta"
# R27-B: operator-gated enforcing without baking FF into compose (default off).
_REDIS_MODE = "dns:operator:mode"
_ALLOWED_MODES = frozenset({"off", "enforcing"})
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)
_file_lock = asyncio.Lock()


def normalize_domain(raw: str) -> str:
    """Lowercase FQDN without trailing dot; raise ValueError if invalid."""
    d = (raw or "").strip().lower().rstrip(".")
    if not d or not _DOMAIN_RE.match(d):
        raise ValueError(f"invalid domain: {raw!r}")
    return d


def blocklist_path() -> Path:
    return Path(config.BLOCKY_BLOCKLIST_PATH)


async def list_blocked() -> list[str]:
    """Return sorted unique domains from the denylist file."""
    path = blocklist_path()

    def _read() -> list[str]:
        if not path.exists():
            return []
        out: list[str] = []
        for line in path.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            try:
                out.append(normalize_domain(s))
            except ValueError:
                continue
        return sorted(set(out))

    return await asyncio.to_thread(_read)


async def add_block(domain: str) -> bool:
    """Append domain to denylist file + Redis. True if newly added."""
    d = normalize_domain(domain)
    async with _file_lock:
        current = await list_blocked()
        if d in current:
            await _redis_set(d)
            return False
        path = blocklist_path()

        def _append() -> None:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as fh:
                fh.write(f"{d}\n")

        await asyncio.to_thread(_append)
        await _redis_set(d)
        await _stamp_last_block(d)
        return True


async def last_block_meta() -> dict[str, Any]:
    """PR30: last successful block add timestamp (Redis; optional)."""
    if database.redis_client is None:
        return {}
    try:
        raw = await redis_call_or_none(database.redis_client.hgetall, _REDIS_META)
        if not raw:
            return {}
        out: dict[str, Any] = {}
        for k, v in raw.items():
            key = k.decode() if isinstance(k, bytes) else str(k)
            val = v.decode() if isinstance(v, bytes) else str(v)
            out[key] = val
        return out
    except Exception:
        return {}


async def _stamp_last_block(domain: str) -> None:
    if database.redis_client is None:
        return
    try:
        await redis_call_or_none(
            database.redis_client.hset,
            _REDIS_META,
            mapping={
                "last_block_at": datetime.now(UTC).isoformat(),
                "last_block_domain": domain,
            },
        )
    except Exception:
        pass


async def remove_block(domain: str) -> bool:
    """Remove domain from denylist file + Redis. True if it was present."""
    d = normalize_domain(domain)
    async with _file_lock:
        current = await list_blocked()
        if d not in current:
            await _redis_del(d)
            return False
        path = blocklist_path()
        remaining = [x for x in current if x != d]

        def _rewrite() -> None:
            path.parent.mkdir(parents=True, exist_ok=True)
            body = "# amastan custom denylist — managed by sidecar POST/DELETE /dns/block\n"
            body += "".join(f"{x}\n" for x in remaining)
            path.write_text(body, encoding="utf-8")

        await asyncio.to_thread(_rewrite)
        await _redis_del(d)
        return True


async def _redis_set(domain: str) -> None:
    if database.redis_client is None:
        return
    await redis_call_or_none(database.redis_client.set, f"{_REDIS_PREFIX}{domain}", "1")


async def _redis_del(domain: str) -> None:
    if database.redis_client is None:
        return
    await redis_call_or_none(database.redis_client.delete, f"{_REDIS_PREFIX}{domain}")


async def get_operator_mode() -> str:
    """R27-B: off | enforcing (Redis). Default off — never auto-enable."""
    if database.redis_client is None:
        return "off"
    raw = await redis_call_or_none(database.redis_client.get, _REDIS_MODE)
    if not raw:
        return "off"
    mode = (raw.decode() if isinstance(raw, bytes) else str(raw)).strip().lower()
    return mode if mode in _ALLOWED_MODES else "off"


async def set_operator_mode(mode: str) -> str:
    """Set operator DNS mode. Requires explicit caller --confirm at CLI/API."""
    m = (mode or "").strip().lower()
    if m not in _ALLOWED_MODES:
        raise ValueError(f"mode must be one of {sorted(_ALLOWED_MODES)}")
    if database.redis_client is None:
        raise RuntimeError("redis_unavailable")
    if m == "off":
        await redis_call_or_none(database.redis_client.delete, _REDIS_MODE)
    else:
        await redis_call_or_none(database.redis_client.set, _REDIS_MODE, m)
    return m


async def dns_blocking_active() -> bool:
    """True when compose FF is on OR operator mode is enforcing (R27-B)."""
    if bool(getattr(config, "FF_DNS_BLOCKING_ENABLED", False)):
        return True
    return (await get_operator_mode()) == "enforcing"
