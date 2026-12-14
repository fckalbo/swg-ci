"""Policy domain types for classify fast-path decisions."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any


# Verdict dicts or Starlette JSONResponse (fail-open / circuit-breaker paths).
PolicyResponse = Any


class PolicyOutcome(str, Enum):
    """Result of policy evaluation before ML scoring."""

    ALLOW = "allow"
    BLOCK = "block"
    # D14: AI-only suspicion (cached score) — warning page, not a block event.
    WARN = "warn"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class PolicyDecision:
    """Policy gate outcome; ``response`` is set when not ``UNKNOWN``."""

    outcome: PolicyOutcome
    response: PolicyResponse | None = None
    hit_type: str = ""
