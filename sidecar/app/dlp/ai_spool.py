"""Tmpfs spool writer for Edge AI classifier (``/run/ai-swg/spool/``)."""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import AsyncIterator
from pathlib import Path

from .. import config
from .queue import DlpSpoolTooLargeError, MAX_FILE_SPOOL_SIZE

logger = logging.getLogger(__name__)

_SAFE_ID = re.compile(r"[^a-zA-Z0-9._-]+")


def _sanitize_id(value: str, *, max_len: int = 64) -> str:
    cleaned = _SAFE_ID.sub("_", (value or "global").strip())[:max_len]
    return cleaned or "global"


def ai_spool_path(*, tenant_id: str, correlation_id: str) -> Path:
    """Deterministic spool file path under ``SWG_AI_SPOOL_DIR``."""
    root = Path(config.SWG_AI_SPOOL_DIR)
    name = f"{_sanitize_id(tenant_id)}_{_sanitize_id(correlation_id, max_len=48)}.bin"
    return root / name


async def ensure_ai_spool_dir() -> Path:
    root = Path(config.SWG_AI_SPOOL_DIR)
    await asyncio.to_thread(root.mkdir, parents=True, exist_ok=True)
    return root


async def spool_stream_to_ai_tmpfs(
    stream: AsyncIterator[bytes],
    *,
    tenant_id: str,
    correlation_id: str,
) -> tuple[str, int]:
    """Stream raw binary chunks into the shared tmpfs workspace for GPU inference."""
    await ensure_ai_spool_dir()
    file_path = ai_spool_path(tenant_id=tenant_id, correlation_id=correlation_id)
    total = 0
    loop = asyncio.get_running_loop()

    def _open_handle():
        return file_path.open("wb")

    handle = await loop.run_in_executor(None, _open_handle)
    try:
        async for piece in stream:
            if not piece:
                continue
            total += len(piece)
            if total > MAX_FILE_SPOOL_SIZE:
                raise DlpSpoolTooLargeError(
                    f"DLP spool exceeds limit of {MAX_FILE_SPOOL_SIZE} bytes"
                )
            await loop.run_in_executor(None, handle.write, piece)
    except Exception:
        await loop.run_in_executor(None, handle.close)
        await remove_ai_spool_file(str(file_path))
        raise
    else:
        await loop.run_in_executor(None, handle.close)

    if total == 0:
        await asyncio.to_thread(file_path.touch)

    logger.debug(
        "DLP AI spool written tenant=%s correlation_id=%s bytes=%s path=%s",
        tenant_id,
        correlation_id,
        total,
        file_path,
    )
    return str(file_path), total


async def remove_ai_spool_file(file_path: str | None) -> None:
    if not file_path:
        return
    path = Path(file_path)
    try:
        await asyncio.to_thread(path.unlink, missing_ok=True)
    except OSError:
        logger.warning("AI spool cleanup failed for %s", file_path, exc_info=True)
