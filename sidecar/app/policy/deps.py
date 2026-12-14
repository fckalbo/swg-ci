"""Dependency wiring for policy → classifier facade (avoids circular imports)."""

from __future__ import annotations

from typing import Any

_classifier: Any | None = None


def set_classifier_facade(module: Any) -> None:
    """Register the classifier module once at application startup."""
    global _classifier
    _classifier = module


def get_classifier_facade() -> Any:
    if _classifier is None:
        raise RuntimeError("classifier facade not wired; call set_classifier_facade in lifespan")
    return _classifier
