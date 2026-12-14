"""Server-side gate for the AI guard: available only on the Community pack with the module on."""

from __future__ import annotations

from fastapi import HTTPException

from ..modules.effective import module_enabled
from ..modules.registry_loader import current_pack

MODULE_ID = "ai_guard"


def ai_guard_available() -> bool:
    """True only on the Community pack with ``ai_guard`` on. Lite and paid layouts: never."""
    return current_pack() == "community" and module_enabled(MODULE_ID)


def require_ai_guard():
    """Factory for a FastAPI dependency: 409 module_off unless the AI guard is available."""

    async def _dep():
        if ai_guard_available():
            return
        raise HTTPException(
            status_code=409,
            detail={
                "code": "module_off",
                "module": MODULE_ID,
                "state": "off",
                "reason": "ai_guard is available only on the Community pack with the module on",
            },
        )

    return _dep
