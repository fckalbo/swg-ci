"""Async ClamAV clamd client (INSTREAM + PING) over TCP."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import struct
from dataclasses import dataclass

from .. import config
from .metrics import set_clamav_up

logger = logging.getLogger(__name__)

_CHUNK = 64 * 1024
_pool_sem: asyncio.Semaphore | None = None


@dataclass(frozen=True)
class ClamdResult:
    """Parsed clamd scan outcome."""

    ok: bool
    infected: bool
    signature: str | None
    raw: str
    unavailable: bool = False


def _semaphore() -> asyncio.Semaphore:
    global _pool_sem
    if _pool_sem is None:
        _pool_sem = asyncio.Semaphore(max(1, int(config.CLAMAV_POOL_SIZE)))
    return _pool_sem


async def ping_clamav(*, timeout: float | None = None) -> bool:
    """Return True if clamd answers PONG. Updates ``amastan_clamav_up``."""
    host = config.CLAMAV_HOST
    port = int(config.CLAMAV_PORT)
    to = float(timeout if timeout is not None else min(5.0, config.SCAN_TIMEOUT_SECONDS))
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=to)
        try:
            writer.write(b"zPING\0")
            await writer.drain()
            raw = await asyncio.wait_for(reader.readuntil(b"\0"), timeout=to)
            text = raw.decode("utf-8", errors="replace").strip("\0").strip()
            ok = text.upper() == "PONG"
            set_clamav_up(ok)
            return ok
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
    except Exception as exc:
        logger.debug("clamd ping failed: %s", exc)
        set_clamav_up(False)
        return False


async def scan_bytes(payload: bytes, *, timeout: float | None = None) -> ClamdResult:
    """Scan raw bytes via clamd INSTREAM. Unavailable on connect/protocol errors."""
    host = config.CLAMAV_HOST
    port = int(config.CLAMAV_PORT)
    to = float(timeout if timeout is not None else config.SCAN_TIMEOUT_SECONDS)
    async with _semaphore():
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=to)
        except Exception as exc:
            logger.warning("clamd connect failed: %s", exc)
            set_clamav_up(False)
            return ClamdResult(ok=False, infected=False, signature=None, raw="", unavailable=True)

        try:
            writer.write(b"zINSTREAM\0")
            await writer.drain()
            view = memoryview(payload)
            offset = 0
            while offset < len(view):
                chunk = view[offset : offset + _CHUNK]
                offset += len(chunk)
                writer.write(struct.pack("!I", len(chunk)))
                writer.write(chunk)
                await writer.drain()
            writer.write(struct.pack("!I", 0))
            await writer.drain()
            raw = await asyncio.wait_for(reader.readuntil(b"\0"), timeout=to)
            text = raw.decode("utf-8", errors="replace").strip("\0").strip()
            set_clamav_up(True)
            return _parse_instream(text)
        except Exception as exc:
            logger.warning("clamd INSTREAM failed: %s", exc)
            set_clamav_up(False)
            return ClamdResult(ok=False, infected=False, signature=None, raw="", unavailable=True)
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()


def _parse_instream(text: str) -> ClamdResult:
    """Parse ``stream: OK`` / ``stream: Name FOUND`` style replies."""
    upper = text.upper()
    if "FOUND" in upper:
        sig = None
        if ":" in text:
            after = text.split(":", 1)[1].strip()
            if after.upper().endswith("FOUND"):
                sig = after[: -len("FOUND")].strip() or None
        return ClamdResult(ok=True, infected=True, signature=sig, raw=text, unavailable=False)
    if upper.endswith("OK") or " OK" in upper:
        return ClamdResult(ok=True, infected=False, signature=None, raw=text, unavailable=False)
    logger.warning("unexpected clamd reply: %r", text)
    return ClamdResult(ok=False, infected=False, signature=None, raw=text, unavailable=True)
