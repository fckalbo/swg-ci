"""Bounded on-disk spill buffer for customer log export when webhook delivery backs up.

It is also the queue of events held while the SIEM circuit is open (hunt P2, OPS-01):
oldest first, replayed in order once the circuit closes. Every file change runs under an
exclusive ``flock`` so gunicorn workers and threads never lose an append to a rewrite.
"""

from __future__ import annotations

import contextlib
import contextvars
import fcntl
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
_REDIS_WAITING_KEY = "swg:integrations:export_spill_waiting"
# Destination generation an event was held for (hunt P2 round 3): the replay drops events held
# for a webhook URL that has since been replaced or cleared, and strips the key before sending.
DEST_EPOCH_KEY = "_swg_dest_epoch"
_STREAM_CHUNK = 65536
# W9-1 §13.5: a spill that cannot be written holds its gap off disk (Redis), sent first on drain.
_REDIS_GAP_PENDING_KEY = "swg:siem:export:gap_pending"
# Per spill call (copied into the worker thread by asyncio.to_thread): the current destination
# epoch for an overflow gap, and how many events the overflow dropped (read back by the caller).
_overflow_note: contextvars.ContextVar[dict[str, int] | None] = contextvars.ContextVar("_overflow_note", default=None)

# path -> (file size when last counted, events waiting). Re-counted when the size moved under us.
_waiting_cache: dict[str, tuple[int, int]] = {}


def _spill_path() -> Path:
    return Path(config.SIEM_EXPORT_SPILL_PATH)


def _read_spill_size(path: Path) -> int:
    try:
        return path.stat().st_size if path.is_file() else 0
    except OSError:
        return 0


@contextlib.contextmanager
def _locked(path: Path):
    """Exclusive cross-process lock for every spill file change."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(str(path) + ".lock", "a+b") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def _count_lines_sync(path: Path) -> int:
    if not path.is_file():
        return 0
    n = 0
    try:
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(_STREAM_CHUNK)
                if not chunk:
                    break
                n += chunk.count(b"\n")
    except OSError:
        return 0
    return n


def _waiting_sync(path: Path) -> int:
    """Events waiting in the spill (cached; re-counted when the file size changed)."""
    key = str(path)
    size = _read_spill_size(path)
    cached = _waiting_cache.get(key)
    if cached is None or cached[0] != size:
        cached = (size, _count_lines_sync(path))
        _waiting_cache[key] = cached
    return cached[1]


def _note_waiting_sync(path: Path, count: int) -> int:
    n = max(0, int(count))
    _waiting_cache[str(path)] = (_read_spill_size(path), n)
    return n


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


def gap_event(
    *, label: str, reason: str, count: int | None, ts_from: str | None, ts_to: str | None, epoch: int
) -> dict[str, Any]:
    """A schema-v1 ``gap`` event for events this box lost (R5), stamped for destination ``epoch``
    so replay sends it to the current destination. Same shape as ``siem_forwarder.siem_event_gap``."""
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc).isoformat()
    return {
        "schema_version": 1,
        "timestamp": now,
        "event_type": "gap",
        "url": None,
        "tenant_id": "global",
        "user_id": "system",
        "score": None,
        "verdict": None,
        "admin_user": None,
        "details": {
            "label": label,
            "time_range": {"from": ts_from, "to": ts_to},
            "from": ts_from,
            "to": ts_to,
            "count": count if count is not None else "unknown",
            "count_unknown": count is None,
            "reason": reason,
        },
        "audit_seq": None,
        "source": {"collection": "siem_gap", "mongo_id": label},
        DEST_EPOCH_KEY: epoch,
    }


def _scan_dropped(path: Path, end: int) -> tuple[int, str | None, str | None]:
    """Events in ``path[0:end]`` (whole lines): their count and first/last timestamps. A gap line
    among them carries its own count forward, so a second overflow never loses the first one's."""
    count, first, last = 0, None, None
    with path.open("rb") as inp:
        while inp.tell() < end:
            raw = inp.readline()
            if not raw:
                break
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                count += 1
                continue
            if not isinstance(obj, dict):
                count += 1
                continue
            details = obj.get("details") if isinstance(obj.get("details"), dict) else {}
            if obj.get("event_type") == "gap" and isinstance(details.get("count"), int):
                count += int(details["count"])
                lo, hi = details.get("from"), details.get("to")
            else:
                count += 1
                lo = hi = obj.get("timestamp")
            if isinstance(lo, str) and (first is None or lo < first):
                first = lo
            if isinstance(hi, str) and (last is None or hi > last):
                last = hi
    return count, first, last


# Room kept for the gap line's own growth (count digits, timestamps) when the cut is first placed.
_GAP_SLACK = 64


def _gap_line(path: Path, start: int, epoch: int) -> tuple[bytes, int, int]:
    """The ``spill_overflow`` gap line for dropping ``path[0:start]``, the events it newly drops,
    and the events earlier gap lines in that range already counted."""
    lost, first, last = _scan_dropped(path, start)
    gap = gap_event(label="spill", reason="spill_overflow", count=lost, ts_from=first, ts_to=last, epoch=epoch)
    return (json.dumps(gap, separators=(",", ":")) + "\n").encode("utf-8"), lost, _scan_gap_counts(path, start)


def _truncate_keep_newest_half_sync(path: Path, payload: bytes, max_bytes: int) -> tuple[bool, int]:
    """Drop oldest ~half of spill via streaming copy (no full-file RAM load). The dropped events are
    replaced by one ``gap`` (reason ``spill_overflow``) at the front of what remains (R5); the
    number newly dropped is put in ``_overflow_note``. The gap line counts against ``max_bytes``:
    the cut moves past more of the oldest lines until gap + kept + new line fit (with no line kept,
    gap + new line is the floor). Returns (accepted, new_size)."""
    size = _read_spill_size(path)
    if not path.is_file() or size == 0:
        return False, size
    note = _overflow_note.get()
    epoch = int((note or {}).get("epoch") or 0)
    try:
        start = _line_aligned_offset(path, size // 2)
        gap, lost, gap_lines = _gap_line(path, start, epoch)
        room = max_bytes - len(payload) - len(gap) - _GAP_SLACK
        if size - start > room:
            start = _line_aligned_offset(path, size - max(0, room)) if room > 0 else size
            gap, lost, gap_lines = _gap_line(path, start, epoch)
        while start < size and len(gap) + (size - start) + len(payload) > max_bytes:
            start = _line_aligned_offset(path, start)
            gap, lost, gap_lines = _gap_line(path, start, epoch)
        tmp = path.with_suffix(path.suffix + ".tmp")
        with tmp.open("wb") as out:
            out.write(gap)
            _stream_copy_from(path, start, out)
            out.write(payload)
        os.replace(tmp, path)
        if note is not None:
            note["dropped"] = int(note.get("dropped") or 0) + max(0, lost - gap_lines)
        return True, _read_spill_size(path)
    except OSError:
        logger.warning("export spill truncate failed", exc_info=True)
        return False, size


def _scan_gap_counts(path: Path, end: int) -> int:
    """Events already counted by gap lines in ``path[0:end]`` (they were dropped earlier)."""
    total = 0
    with path.open("rb") as inp:
        while inp.tell() < end:
            raw = inp.readline()
            if not raw:
                break
            if b'"event_type":"gap"' not in raw:
                continue
            try:
                obj = json.loads(raw.strip().decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            details = obj.get("details") if isinstance(obj, dict) and isinstance(obj.get("details"), dict) else {}
            if obj.get("event_type") == "gap" and isinstance(details.get("count"), int):
                total += int(details["count"])
    return total


def _append_line_sync(path: Path, line: str, max_bytes: int) -> tuple[bool, int]:
    """Append one JSONL line; rotate/truncate oldest half when over cap. Returns (accepted, new_size)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = (line if line.endswith("\n") else line + "\n").encode("utf-8")
    with _locked(path):
        before = _waiting_sync(path)
        size = _read_spill_size(path)
        if size + len(payload) <= max_bytes:
            try:
                with path.open("ab") as fh:
                    fh.write(payload)
                _note_waiting_sync(path, before + 1)
                return True, size + len(payload)
            except OSError:
                return False, size
        out = _truncate_keep_newest_half_sync(path, payload, max_bytes)
        _waiting_cache.pop(str(path), None)
        return out


def _read_batch_sync(path: Path, max_lines: int) -> tuple[list[dict[str, Any]], bytes]:
    """Pop up to ``max_lines`` JSON objects from the front of the spill file (streaming)."""
    if not path.is_file():
        return [], b""
    with _locked(path):
        return _read_batch_locked(path, max_lines)


def _read_batch_locked(path: Path, max_lines: int) -> tuple[list[dict[str, Any]], bytes]:
    if not path.is_file():
        return [], b""
    before = _waiting_sync(path)
    events: list[dict[str, Any]] = []
    consumed = 0
    tmp = path.with_suffix(path.suffix + ".drain")
    try:
        with path.open("rb") as inp, tmp.open("wb") as out:
            while len(events) < max_lines:
                line = inp.readline()
                if not line:
                    break
                consumed += line.count(b"\n")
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
            _note_waiting_sync(path, before - consumed)
        else:
            tmp.unlink(missing_ok=True)
    except OSError:
        logger.warning("export spill batch read failed", exc_info=True)
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        return [], b""
    return events, b""


def _requeue_front_sync(path: Path, events: list[dict[str, Any]]) -> int:
    """Put events back at the front (oldest first) after a failed replay. Returns waiting count."""
    if not events:
        return _waiting_sync(path)
    with _locked(path):
        before = _waiting_sync(path)
        tmp = path.with_suffix(path.suffix + ".requeue")
        try:
            with tmp.open("wb") as out:
                for ev in events:
                    out.write((json.dumps(ev, separators=(",", ":")) + "\n").encode("utf-8"))
                if path.is_file():
                    _stream_copy_from(path, 0, out)
            os.replace(tmp, path)
        except OSError:
            logger.warning("export spill requeue failed", exc_info=True)
            with contextlib.suppress(OSError):
                tmp.unlink(missing_ok=True)
            return before
        return _note_waiting_sync(path, before + len(events))


async def _current_dest_epoch() -> int:
    from .log_export import get_log_export_config

    try:
        return int((await get_log_export_config()).get("destination_epoch") or 0)
    except Exception:
        return 0


async def spill_export_event(event: dict[str, Any]) -> bool:
    """Persist event to bounded spill file. Returns False when dropped; never raises (W9-1 §13.5).

    A full spill drops its oldest half behind one ``spill_overflow`` gap. A write that fails
    (disk full, an OSError) counts the drop and records a pending gap in Redis, which the next
    drain sends first."""
    epoch = await _current_dest_epoch()
    stamped = dict(event)
    stamped.setdefault(DEST_EPOCH_KEY, epoch)
    line = json.dumps(stamped, separators=(",", ":"), default=str)
    max_bytes = config.SIEM_EXPORT_SPILL_MAX_BYTES

    note = {"epoch": epoch, "dropped": 0}

    def _do() -> tuple[bool, int]:
        return _append_line_sync(_spill_path(), line, max_bytes)

    token = _overflow_note.set(note)
    try:
        ok, new_size = await run_blocking(_do)
    except Exception:  # noqa: BLE001 - a broken disk must not lose the count (R5)
        logger.warning("export spill write failed", exc_info=True)
        ok, new_size = False, _read_spill_size(_spill_path())
    finally:
        _overflow_note.reset(token)
    dropped = int(note.get("dropped") or 0)
    if dropped > 0:
        logger.error("SIEM spill full: %s oldest held events dropped, gap event written", dropped)
        await _incr_dropped(dropped)
    if not ok:
        await _incr_dropped(1)
        await _record_pending_gap(stamped.get("timestamp"))
        return False
    await _set_spill_bytes(new_size)
    await _publish_waiting()
    return True


@contextlib.asynccontextmanager
async def _pending_gap_lock():
    """The spill file lock, held around the Redis read-modify-write of the pending gap. When the
    lock file itself cannot be opened (the disk is the problem) the update goes on unlocked."""
    path = _spill_path()
    fh = None
    try:
        def _take():
            path.parent.mkdir(parents=True, exist_ok=True)
            handle = open(str(path) + ".lock", "a+b")  # noqa: SIM115 - released below
            fcntl.flock(handle, fcntl.LOCK_EX)
            return handle

        fh = await run_blocking(_take)
    except OSError:
        logger.warning("SIEM pending-gap update without the spill lock", exc_info=True)
    try:
        yield
    finally:
        if fh is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(fh, fcntl.LOCK_UN)
                fh.close()


async def _record_pending_gap(ts: Any) -> None:
    """Add one lost event to the pending ``spill_write_failed`` gap (off disk, in Redis)."""
    stamp = ts if isinstance(ts, str) else None
    try:
        from .. import database

        r = database.redis_client
        if r is None:
            raise RuntimeError("redis not available")
        async with _pending_gap_lock():
            raw = await r.get(_REDIS_GAP_PENDING_KEY)
            rec = json.loads(raw) if raw else {}
            if not isinstance(rec, dict):
                rec = {}
            count = int(rec.get("count") or 0) + 1
            lo, hi = rec.get("from"), rec.get("to")
            if stamp and (not isinstance(lo, str) or stamp < lo):
                lo = stamp
            if stamp and (not isinstance(hi, str) or stamp > hi):
                hi = stamp
            await r.set(
                _REDIS_GAP_PENDING_KEY,
                json.dumps({"count": count, "from": lo, "to": hi, "reason": "spill_write_failed"}),
            )
    except Exception:  # noqa: BLE001 - nothing else can hold it: say so loudly
        logger.error("SIEM event lost with no gap record (spill and Redis both failed)", exc_info=True)


async def _take_pending_gap() -> dict[str, Any] | None:
    """The pending ``spill_write_failed`` gap as an event (cleared in the same step), or None."""
    try:
        from .. import database

        r = database.redis_client
        if r is None:
            return None
        async with _pending_gap_lock():
            raw = await r.get(_REDIS_GAP_PENDING_KEY)
            if not raw:
                return None
            await r.delete(_REDIS_GAP_PENDING_KEY)
        rec = json.loads(raw)
        if not isinstance(rec, dict) or int(rec.get("count") or 0) <= 0:
            return None
    except Exception:  # noqa: BLE001
        logger.warning("SIEM pending gap read failed", exc_info=True)
        return None
    return gap_event(
        label="spill",
        reason=str(rec.get("reason") or "spill_write_failed"),
        count=int(rec["count"]),
        ts_from=rec.get("from"),
        ts_to=rec.get("to"),
        epoch=await _current_dest_epoch(),
    )


def _discard_sync(path: Path) -> int:
    if not path.is_file():
        _waiting_cache.pop(str(path), None)
        return 0
    with _locked(path):
        n = _waiting_sync(path)
        try:
            path.unlink(missing_ok=True)
        except OSError:
            logger.warning("export spill discard failed", exc_info=True)
            return 0
        _note_waiting_sync(path, 0)
        return n


async def discard_spill() -> int:
    """Drop every held event (the destination they were held for is gone). Returns the count."""
    path = _spill_path()
    n = await run_blocking(lambda: _discard_sync(path))
    await _set_spill_bytes(_read_spill_size(path))
    await _publish_waiting()
    return n


async def requeue_spill_front(events: list[dict[str, Any]]) -> None:
    """Return a batch that failed to replay to the front of the queue, keeping order."""
    path = _spill_path()
    await run_blocking(lambda: _requeue_front_sync(path, events))
    await _set_spill_bytes(_read_spill_size(path))
    await _publish_waiting()


async def spill_waiting_count() -> int:
    """Events waiting on this box (spilled or held while the circuit is open)."""
    path = _spill_path()
    return await run_blocking(lambda: _waiting_sync(path))


async def drain_spill_batch(max_lines: int | None = None) -> list[dict[str, Any]]:
    """Read a batch of events from spill file for retry delivery."""
    n = max_lines or config.SIEM_EXPORT_SPILL_DRAIN_BATCH

    def _do() -> tuple[list[dict[str, Any]], bytes]:
        return _read_batch_sync(_spill_path(), n)

    events, _ = await run_blocking(_do)
    if events:
        await _set_spill_bytes(_read_spill_size(_spill_path()))
        await _publish_waiting()
    # W9-1 §13.5: a gap held off disk goes first; a failed delivery requeues it like any event.
    gap = await _take_pending_gap()
    if gap is not None:
        events = [gap, *events]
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
    waiting: int | None = None
    try:
        from .. import database

        r = database.redis_client
        if r is not None:
            raw = await r.get(_REDIS_WAITING_KEY)
            if raw not in (None, ""):
                waiting = max(0, int(raw))
    except Exception:
        waiting = None
    if waiting is None:
        # No leader count published yet: count this box's queue.
        waiting = await run_blocking(lambda: _waiting_sync(path))
    cap = config.SIEM_EXPORT_SPILL_MAX_BYTES
    pct = min(100, int((size / cap) * 100)) if cap > 0 else 0
    return {
        "spill_bytes": size,
        "spill_cap_bytes": cap,
        "buffer_pct": pct,
        "dropped_total": dropped,
        "waiting_count": waiting,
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


async def _publish_waiting() -> None:
    """Publish the waiting count so every node's SIEM page shows the forwarder's queue."""
    try:
        from .. import database

        r = database.redis_client
        if r is None:
            return
        path = _spill_path()
        n = await run_blocking(lambda: _waiting_sync(path))
        await r.set(_REDIS_WAITING_KEY, str(n))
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
