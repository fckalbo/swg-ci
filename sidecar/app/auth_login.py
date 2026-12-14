"""Public login endpoint — re-exports BFF auth router (see ``routers/auth.py``)."""

from .routers.auth import router

__all__ = ["router"]
