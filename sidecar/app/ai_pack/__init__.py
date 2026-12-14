"""AI pack: the one catalogue of AI apps and the code that reads it."""

from __future__ import annotations

# The AI guard's dlp_events rows that are not violations: a preview rule's hit (the request went on
# unchanged, §11) and a request an admin explicitly excepted. Every dlp_events reader that counts
# detections or opens investigation cases leaves them out (internal_routes._risk_action writes them).
NOT_A_VIOLATION_CHANNEL = "ai_prompt"
NOT_A_VIOLATION_ACTIONS = ("preview", "exception")


def without_preview_or_exception() -> dict:
    """A Mongo filter clause (merge it into a query) that drops AI preview and exception rows.

    Only rows on the AI guard's channel are dropped, so no other channel's row is touched."""
    return {"$nor": [{"channel": NOT_A_VIOLATION_CHANNEL,
                      "risk_action": {"$in": list(NOT_A_VIOLATION_ACTIONS)}}]}
