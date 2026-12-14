"""Appliance module registry (doc 24 §B)."""

from .effective import effective_modules_snapshot, module_enabled, module_states, require_module

__all__ = [
    "effective_modules_snapshot",
    "module_enabled",
    "module_states",
    "require_module",
]
