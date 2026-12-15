"""Directory identity helpers (team web rules + console role map). Not SSO/MFA replacement."""

from .team_rules import router

__all__ = ["router"]
