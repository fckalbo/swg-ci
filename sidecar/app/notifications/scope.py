"""Which inbox rows a console role may see (W8 scoped bell, spec §5.3; CTO default 2026-12-21).

The scope is a Mongo filter on ``category``, applied on the server for every bell route: the client
gate only hides. Auditor and up see every category; a security analyst sees Security and Data leak
rows; helpdesk sees the PC agent rows (category ``devices``). A person with several roles sees the
union of their scopes.

W11 s4 (D1): a role-only category (``preferences.ROLE_ONLY_CATEGORIES``: ``rules`` for admin and superadmin) is
hidden from every other role, also from the roles that see the whole inbox: their filter becomes ``$nin`` of the
hidden categories (a row stored without a category stays visible), and the cache and copy keys carry them.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ..auth import Identity
from .preferences import ROLE_ONLY_CATEGORIES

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


def hidden_for(principal: Identity) -> tuple[str, ...]:
    """W11 s4: the role-only categories this person lacks the role for, sorted."""
    roles = _roles(principal)
    return tuple(sorted(c for c, allowed in ROLE_ONLY_CATEGORIES.items() if not roles & allowed))


def mongo_filter(categories: list[str] | None, hidden: Iterable[str] = ()) -> dict[str, Any]:
    if categories is not None:
        return {"category": {"$in": list(categories)}}
    hidden = sorted(set(hidden))
    return {"category": {"$nin": hidden}} if hidden else {}  # $nin keeps a row with no category visible


def scope_key(categories: list[str] | None, hidden: Iterable[str] = ()) -> str:
    if categories is not None:
        return ",".join(categories)
    return "all" + "".join(f"-{c}" for c in sorted(set(hidden)))  # "all" (admin) vs "all-rules" (auditor)
