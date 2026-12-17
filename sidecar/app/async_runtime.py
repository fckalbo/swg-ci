"""
Async runtime helpers: tracked background tasks and blocking work off the event loop.

Python's default asyncio loop runs coroutines on a single thread. Any blocking sync call
(psutil, bcrypt, urllib, disk I/O) stalls all concurrent requests until it returns.
Use ``run_blocking()`` (``asyncio.to_thread``) for those calls inside ``async def`` handlers.

Background ``asyncio.create_task()`` coroutines must be referenced until they finish;
otherwise they can be garbage-collected before completion. Use ``create_tracked_task()``.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Callable, Coroutine
from typing import Any, TypeVar

logger = logging.getLogger(__name__)

_T = TypeVar("_T")

_tracked_tasks: set[asyncio.Task[Any]] = set()


def create_tracked_task(
    coro: Coroutine[Any, Any, _T],
    *,
    name: str | None = None,
) -> asyncio.Task[_T]:
    """Schedule ``coro`` and retain a strong reference until it completes."""
    task = asyncio.create_task(coro, name=name)
    _tracked_tasks.add(task)

    def _done(t: asyncio.Task[_T]) -> None:
        """Drop task from registry and log unhandled exceptions."""
        _tracked_tasks.discard(t)
        if t.cancelled():
            return
        exc = t.exception()
        if exc is not None:
            logger.error("Background task %r failed", name or t.get_name(), exc_info=exc)

    task.add_done_callback(_done)
    return task


async def cancel_tracked_tasks() -> None:
    """Cancel all tasks started via ``create_tracked_task`` and await completion."""
    pending = list(_tracked_tasks)
    if not pending:
        return
    for task in pending:
        task.cancel()
    results = await asyncio.gather(*pending, return_exceptions=True)
    for result in results:
        if isinstance(result, Exception) and not isinstance(result, asyncio.CancelledError):
            logger.debug("Tracked task ended with: %s", result)


async def cancel_tracked_tasks_named(names: frozenset[str] | set[str]) -> None:
    """Cancel tracked tasks whose ``Task.get_name()`` is in ``names``."""
    pending = [t for t in list(_tracked_tasks) if t.get_name() in names]
    if not pending:
        return
    for task in pending:
        task.cancel()
    await asyncio.gather(*pending, return_exceptions=True)


async def run_blocking(func: Callable[..., _T], /, *args: Any, **kwargs: Any) -> _T:
    """Run a blocking callable in the default thread pool (non-blocking for the event loop)."""
    if kwargs:
        return await asyncio.to_thread(func, *args, **kwargs)
    return await asyncio.to_thread(func, *args)


def collect_psutil_hardware_metrics() -> dict[str, float]:
    """Sample CPU and memory utilization via psutil (blocking; use via ``run_blocking``).

    Returns:
        Dict with percent and MB fields for hardware-metrics endpoint.

    Side effects:
        Blocks ~100ms for ``cpu_percent(interval=0.1)``.

    Raises:
        Propagates psutil errors to the caller.
    """
    import psutil

    cpu_usage = psutil.cpu_percent(interval=0.1)
    memory_info = psutil.virtual_memory()
    return {
        "cpu_usage_percent": float(cpu_usage),
        "memory_usage_percent": float(memory_info.percent),
        "memory_used_mb": round(memory_info.used / (1024 * 1024), 2),
        "memory_total_mb": round(memory_info.total / (1024 * 1024), 2),
    }


def write_gzip_json_backup(path: "Path", payload: dict) -> int:
    """Serialize ``payload`` to JSON and write gzip-compressed bytes to ``path``.

    Args:
        path: Destination file path.
        payload: JSON-serializable mapping.

    Returns:
        Compressed file size in bytes.

    Side effects:
        Creates/overwrites ``path`` on disk.

    Raises:
        Propagates I/O or JSON errors.
    """
    return write_gzip_json_backup_sized(path, payload)[0]


def write_gzip_json_backup_sized(path: "Path", payload: dict) -> tuple[int, int]:
    """Like ``write_gzip_json_backup``; returns ``(compressed bytes, inflated JSON bytes)``.

    The inflated size is what a verify or restore of this file decompresses.
    """
    import gzip
    import json
    from pathlib import Path

    p = Path(path)
    raw = json.dumps(payload, default=str).encode("utf-8")
    compressed = gzip.compress(raw, compresslevel=6)
    p.write_bytes(compressed)
    return len(compressed), len(raw)


def read_gzip_json_backup(path: "Path") -> dict:
    """Read gzip-compressed JSON backup written by ``write_gzip_json_backup``.

    Args:
        path: Backup file path.

    Returns:
        Deserialized dict.

    Side effects:
        Reads from disk.

    Raises:
        Propagates I/O, gzip, or JSON errors.
    """
    import gzip
    import json
    from pathlib import Path

    raw = gzip.decompress(Path(path).read_bytes())
    return json.loads(raw.decode("utf-8"))


def prometheus_metrics_payload() -> bytes:
    """Collect Prometheus text exposition format for ``GET /metrics``."""
    from .prometheus_multiproc import metrics_payload

    return metrics_payload()


def decode_tranco_zip(raw_bytes: bytes) -> str:
    """Extract the first ``.csv`` member from a Tranco top-list zip archive.

    Args:
        raw_bytes: Zip file bytes.

    Returns:
        CSV text (UTF-8 with replacement on decode errors).

    Side effects:
        None.

    Raises:
        ValueError: When the archive contains no ``.csv`` file.
    """
    import io
    import zipfile

    buf = io.BytesIO(raw_bytes)
    with zipfile.ZipFile(buf) as zf:
        names = [n for n in zf.namelist() if n.lower().endswith(".csv")]
        if not names:
            raise ValueError("Tranco zip archive contains no .csv file")
        raw = zf.read(names[0])
    return raw.decode("utf-8", errors="replace")
