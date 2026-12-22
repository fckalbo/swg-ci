"""CPU-bound password hashing off the asyncio event loop.

W6F LAB1-CONSOLE-SIGNIN-HANG: console sign-in work runs on its own small pool
(``CONSOLE_AUTH_THREADS``), not the default executor that classify shares. A full default pool
(lazy Milvus connects, model loads, page parsing) cannot queue a sign-in; past
``CONSOLE_AUTH_TIMEOUT_SECONDS`` the sign-in answers 503 "busy" (``ConsoleAuthBusy``).
"""

from __future__ import annotations

import asyncio
import contextvars
import functools
import logging
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any, TypeVar

import bcrypt
from fastapi import HTTPException, status

from . import config
from .password_policy import normalize_password

logger = logging.getLogger(__name__)

_T = TypeVar("_T")

_console_auth_pool: ThreadPoolExecutor | None = None
_console_auth_pool_lock = threading.Lock()


class ConsoleAuthBusy(HTTPException):
    """The sign-in pool did not answer in time: say so (503 + Retry-After), never hang."""

    def __init__(self) -> None:
        super().__init__(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Sign-in is busy; try again in a few seconds",
            headers={"Retry-After": "5"},
        )


def console_auth_executor() -> ThreadPoolExecutor:
    """Per-process pool for console sign-in work (created on first use, after the gunicorn fork)."""
    global _console_auth_pool
    if _console_auth_pool is None:
        with _console_auth_pool_lock:
            if _console_auth_pool is None:
                _console_auth_pool = ThreadPoolExecutor(
                    max_workers=config.CONSOLE_AUTH_THREADS, thread_name_prefix="console-auth"
                )
    return _console_auth_pool


async def run_console_auth(func: Callable[..., _T], /, *args: Any, **kwargs: Any) -> _T:
    """Run blocking sign-in work on the console pool, bounded by ``CONSOLE_AUTH_TIMEOUT_SECONDS``.

    Raises:
        ConsoleAuthBusy: the pool did not finish in time. A queued item is cancelled; a running
            bcrypt call ends on its own within its cost.
    """
    loop = asyncio.get_running_loop()
    call = functools.partial(contextvars.copy_context().run, func, *args, **kwargs)
    try:
        return await asyncio.wait_for(
            loop.run_in_executor(console_auth_executor(), call),
            timeout=config.CONSOLE_AUTH_TIMEOUT_SECONDS,
        )
    except asyncio.TimeoutError:
        logger.warning(
            "Console sign-in work (%s) did not finish within %.1f s; answering busy",
            getattr(func, "__name__", "call"),
            config.CONSOLE_AUTH_TIMEOUT_SECONDS,
        )
        raise ConsoleAuthBusy() from None


async def check_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a bcrypt hash without blocking the event loop.

    Args:
        password: User-supplied secret (NFKC-normalised before compare).
        password_hash: Stored bcrypt digest (UTF-8 string).

    Returns:
        True when bcrypt reports a match; False on mismatch or decode errors.

    Side effects:
        Runs bcrypt on the console sign-in pool via ``run_console_auth``.

    Raises:
        ConsoleAuthBusy: the sign-in pool did not answer in time (503; never read as a mismatch).
        Other errors are swallowed and return False.
    """
    try:
        normalised = normalize_password(password)
        return await run_console_auth(
            bcrypt.checkpw,
            normalised.encode("utf-8"),
            password_hash.encode("utf-8"),
        )
    except ConsoleAuthBusy:
        raise
    except Exception:
        return False


async def hash_password(password: str) -> str:
    """Hash a password with bcrypt off the asyncio event loop.

    Args:
        password: Plaintext secret to hash (NFKC-normalised first).

    Returns:
        bcrypt digest as a UTF-8 string.

    Side effects:
        Runs bcrypt on the console sign-in pool via ``run_console_auth``.

    Raises:
        ConsoleAuthBusy: the sign-in pool did not answer in time.
        Propagates exceptions from bcrypt on failure.
    """
    normalised = normalize_password(password)

    def _hash() -> str:
        """Generate bcrypt digest for ``password`` (runs in worker thread)."""
        return bcrypt.hashpw(normalised.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

    return await run_console_auth(_hash)
