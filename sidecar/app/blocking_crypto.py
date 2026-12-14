"""CPU-bound password hashing off the asyncio event loop."""

from __future__ import annotations

import bcrypt

from .async_runtime import run_blocking
from .password_policy import normalize_password


async def check_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a bcrypt hash without blocking the event loop.

    Args:
        password: User-supplied secret (NFKC-normalised before compare).
        password_hash: Stored bcrypt digest (UTF-8 string).

    Returns:
        True when bcrypt reports a match; False on mismatch or decode errors.

    Side effects:
        Runs bcrypt in a thread pool via ``run_blocking``.

    Raises:
        None (errors are swallowed and return False).
    """
    try:
        normalised = normalize_password(password)
        return await run_blocking(
            bcrypt.checkpw,
            normalised.encode("utf-8"),
            password_hash.encode("utf-8"),
        )
    except Exception:
        return False


async def hash_password(password: str) -> str:
    """Hash a password with bcrypt off the asyncio event loop.

    Args:
        password: Plaintext secret to hash (NFKC-normalised first).

    Returns:
        bcrypt digest as a UTF-8 string.

    Side effects:
        Runs bcrypt in a thread pool via ``run_blocking``.

    Raises:
        Propagates exceptions from bcrypt / thread pool on failure.
    """
    normalised = normalize_password(password)

    def _hash() -> str:
        """Generate bcrypt digest for ``password`` (runs in worker thread)."""
        return bcrypt.hashpw(normalised.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

    return await run_blocking(_hash)
