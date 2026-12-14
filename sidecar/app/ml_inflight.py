"""Semaphore limiting concurrent ML scoring work per sidecar process."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from . import config

_semaphore: asyncio.Semaphore | None = None


def _get_semaphore() -> asyncio.Semaphore:
    global _semaphore
    if _semaphore is None:
        _semaphore = asyncio.Semaphore(config.CLASSIFY_ML_MAX_INFLIGHT)
    return _semaphore


class MlSlotWaitTimeout(Exception):
    """Raised when no ML inference slot is available within the wait budget."""


@asynccontextmanager
async def acquire_ml_slot():
    """Bound parallel Triton/Milvus/page-fetch work during classify."""
    sem = _get_semaphore()
    try:
        await asyncio.wait_for(sem.acquire(), timeout=config.CLASSIFY_SLOT_WAIT_TIMEOUT_SECONDS)
    except asyncio.TimeoutError as exc:
        raise MlSlotWaitTimeout(
            f"ML slot unavailable after {config.CLASSIFY_SLOT_WAIT_TIMEOUT_SECONDS}s"
        ) from exc
    try:
        yield
    finally:
        sem.release()
