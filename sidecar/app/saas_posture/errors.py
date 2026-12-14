"""Graph / connector errors mapped to degraded reasons."""

from __future__ import annotations

from datetime import datetime


class GraphError(Exception):
    reason: str = "egress_blocked"

    def __init__(self, message: str = "", *, reason: str | None = None):
        super().__init__(message)
        if reason:
            self.reason = reason


class GraphThrottleError(GraphError):
    reason = "throttled_until"

    def __init__(self, message: str = "", *, until: datetime | None = None):
        super().__init__(message, reason="throttled_until")
        self.until = until


class GraphScopeError(GraphError):
    reason = "scope_missing"


class GraphCertError(GraphError):
    reason = "cert_expiring"


class GraphDeltaExpiredError(GraphError):
    reason = "delta_token_expired_full_resync"
