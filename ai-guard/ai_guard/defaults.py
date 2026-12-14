"""The built-in action table: what each class does with each data type when the admin sets nothing.

Equal to sidecar/app/ai_pack/policy_model.BUILTIN_ACTIONS; sidecar/tests/test_ai_guard_contract.py pins
it. The guard never imports sidecar code at runtime. No heavy imports (the contract test loads this
module from the sidecar venv).
"""
from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

CLASSES = ("chat", "api", "coding", "mcp")
DATA_TYPES = ("card_number", "bank_account", "national_id", "secret_key", "password", "business_id", "classification")
EXCEPTION_REASONS = DATA_TYPES + ("custom_rule",)
WARN_ONLY = frozenset({"business_id", "classification"})        # their only actions are allow | warn
NEVER_ESCALATE = frozenset({"business_id"})                      # recorded, never blocked (R49)

_ROW = MappingProxyType({t: ("warn" if t in WARN_ONLY else "block") for t in DATA_TYPES})
BUILTIN_ACTIONS: Mapping[str, Mapping[str, str]] = MappingProxyType({c: _ROW for c in CLASSES})


def allowed_actions(data_type: str) -> tuple[str, ...]:
    return ("allow", "warn") if data_type in WARN_ONLY else ("allow", "warn", "block")
