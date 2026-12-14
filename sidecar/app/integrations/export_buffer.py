"""Bounded on-disk spill buffer for customer log export when webhook delivery backs up."""

from __future__ import annotations

import contextlib
import json
import logging
import os
from pathlib import Path
from typing import Any

from .. import config
from ..async_runtime import run_blocking

logger = logging.getLogger(__name__)

_REDIS_DROPPED_KEY = "swg:integrations:export_dropped_total"
_REDIS_SPILL_BYTES_KEY = "swg:integrations:export_spill_bytes"
_STREAM_CHUNK = 65536


def _spill_path() -> Path:
    return Path(config.SIEM_EXPORT_SPILL_PATH)


def _read_spill_size(path: Path) -> int:
    try:
        return path.stat().st_size if path.is_file() else 0
    except OSError:
        return 0


def _line_aligned_offset(path: Path, byte_offset: int) -> int:
    """Seek to ``byte_offset`` and return the start of the next full line."""
    with path.open("rb") as fh:
        fh.seek(min(byte_offset, max(0, _read_spill_size(path))))
        fh.readline()
        return fh.tell()


def _stream_copy_from(path: Path, start: int, out) -> None:
    """Copy bytes from ``start`` to EOF into file-like ``out`` in fixed chunks."""
    with path.open("rb") as inp:
        inp.seek(start)
        while True:
            chunk = inp.read(_STREAM_CHUNK)
            if not chunk:
                break
            out.write(chunk)


def _truncate_keep_newest_half_sync(path: Path, payload: bytes) -> tuple[bool, int]:
    """Drop oldest ~half of spill via streaming copy (no full-file RAM load)."""
    size = _read_spill_size(path)
    if not path.is_file() or size == 0:
        return False, size
    try:
        start = _line_aligned_offset(path, size // 2)
        tmp = path.with_suffix(path.suffix + ".tmp")
        with tmp.open("wb") as out:
            _stream_copy_from(path, start, out)
            out.write(payload)
        os.replace(tmp, path)
        return True, _read_spill_size(path)
    except OSError:
        logger.warning("export spill truncate failed", exc_info=True)
        return False, size


def _append_line_sync(path: Path, line: str, max_bytes: int) -> tuple[bool, int]:
    """Append one JSONL line; rotate/truncate oldest half when over cap. Returns (accepted, new_size)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = (line if line.endswith("\n") else line + "\n").encode("utf-8")
    size = _read_spill_size(path)
    if size + len(payload) <= max_bytes:
        try:
            with path.open("ab") as fh:
                fh.write(payload)
            return True, size + len(payload)
        except OSError:
            return False, size
    return _truncate_keep_newest_half_sync(path, payload)


def _read_batch_sync(path: Path, max_lines: int) -> tuple[list[dict[str, Any]], bytes]:
    """Pop up to ``max_lines`` JSON objects from the front of the spill file (streaming)."""
    if not path.is_file():
        return [], b""
    events: list[dict[str, Any]] = []
    tmp = path.with_suffix(path.suffix + ".drain")
    try:
        with path.open("rb") as inp, tmp.open("wb") as out:
            while len(events) < max_lines:
                line = inp.readline()
                if not line:
                    break
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    obj = json.loads(stripped.decode("utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    continue
                if isinstance(obj, dict):
                    events.append(obj)
            while True:
                chunk = inp.read(_STREAM_CHUNK)
                if not chunk:
                    break
                out.write(chunk)
        if events:
            remainder = _read_spill_size(tmp)
            if remainder == 0:
                path.unlink(missing_ok=True)
                tmp.unlink(missing_ok=True)
            else:
                os.replace(tmp, path)
        else:
            tmp.unlink(missing_ok=True)
    except OSError:
        logger.warning("export spill batch read failed", exc_info=True)
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        return [], b""
    return events, b""


async def spill_export_event(event: dict[str, Any]) -> bool:
    """Persist event to bounded spill file. Returns False when dropped."""
    line = json.dumps(event, separators=(",", ":"))
    max_bytes = config.SIEM_EXPORT_SPILL_MAX_BYTES

    def _do() -> tuple[bool, int]:
        return _append_line_sync(_spill_path(), line, max_bytes)

    ok, new_size = await run_blocking(_do)
    if not ok:
        await _incr_dropped(1)
        return False
    await _set_spill_bytes(new_size)
    return True


async def drain_spill_batch(max_lines: int | None = None) -> list[dict[str, Any]]:
    """Read a batch of events from spill file for retry delivery."""
    n = max_lines or config.SIEM_EXPORT_SPILL_DRAIN_BATCH

    def _do() -> tuple[list[dict[str, Any]], bytes]:
        return _read_batch_sync(_spill_path(), n)

    events, _ = await run_blocking(_do)
    if events:
        await _set_spill_bytes(_read_spill_size(_spill_path()))
    return events


async def export_buffer_stats() -> dict[str, Any]:
    """Spill file size and drop counter for admin API."""
    path = _spill_path()
    size = _read_spill_size(path)
    dropped = 0
    try:
        from .. import database

        r = database.redis_client
        if r is not None:
            raw = await r.get(_REDIS_DROPPED_KEY)
            if raw:
                dropped = int(raw)
    except Exception:
        pass
    cap = config.SIEM_EXPORT_SPILL_MAX_BYTES
    pct = min(100, int((size / cap) * 100)) if cap > 0 else 0
    return {
        "spill_bytes": size,
        "spill_cap_bytes": cap,
        "buffer_pct": pct,
        "dropped_total": dropped,
        "spill_path": str(path),
    }


async def _incr_dropped(n: int) -> None:
    try:
        from .. import database

        r = database.redis_client
        if r is None:
            return
        await r.incrby(_REDIS_DROPPED_KEY, n)
    except Exception:
        pass


async def _set_spill_bytes(n: int) -> None:
    try:
        from .. import database

        r = database.redis_client
        if r is None:
            return
        await r.set(_REDIS_SPILL_BYTES_KEY, str(max(0, n)))
    except Exception:
        pass
