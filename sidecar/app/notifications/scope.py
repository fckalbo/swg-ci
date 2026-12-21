"""Which inbox rows a console role may see (W8 scoped bell, spec §5.3; CTO default 2026-12-21).

The scope is a Mongo filter on ``category``, applied on the server for every bell route: the client
gate only hides. Auditor and up see every category; a security analyst sees Security and Data leak
rows; helpdesk sees the PC agent rows (category ``devices``). A person with several roles sees the
union of their scopes.
"""

from __future__ import annotations

from typing import Any

from ..auth import Identity

# Roles that see the whole inbox (the old ``auditor`` gate of GET /inbox).
FULL_VIEW_ROLES = frozenset({"superadmin", "admin", "auditor", "policy_editor"})
ROLE_CATEGORIES: dict[str, frozenset[str]] = {
    "soc_analyst": frozenset({"security", "dlp"}),
    "helpdesk": frozenset({"devices"}),
}


def _roles(principal: Identity) -> set[str]:
    return {str(r).strip() for r in (getattr(principal, "roles", None) or []) if str(r).strip()}


def categories_for(principal: Identity) -> list[str] | None:
    """``None`` = every category; otherwise the sorted categories this person may see (may be empty)."""
    roles = _roles(principal)
    if roles & FULL_VIEW_ROLES:
        return None
    cats: set[str] = set()
    for role in roles:
        cats |= ROLE_CATEGORIES.get(role, frozenset())
    return sorted(cats)


def mongo_filter(categories: list[str] | None) -> dict[str, Any]:
    return {} if categories is None else {"category": {"$in": list(categories)}}


def scope_key(categories: list[str] | None) -> str:
    return "all" if categories is None else ",".join(categories)
