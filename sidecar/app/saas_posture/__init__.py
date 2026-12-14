"""SaaS Data Posture (Microsoft 365) — management-plane read-only findings.

Separate from CASB-lite decide()/casb_rules. See docs/.../113-saas-data-posture-architecture-merge.md.
"""

from __future__ import annotations

__all__ = ["enabled"]


def enabled() -> bool:
    from .. import config

    return bool(getattr(config, "FF_SAAS_POSTURE", False))
