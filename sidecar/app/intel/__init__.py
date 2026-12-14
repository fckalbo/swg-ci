"""Threat intel facade (M1 PR3) — refresh + status over threat-fetcher."""

from .routes import router, api_v1_router

__all__ = ["router", "api_v1_router"]
