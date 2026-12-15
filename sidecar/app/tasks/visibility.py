"""Server-side task visibility by console role (§4.3 / §4.6)."""

from __future__ import annotations

from typing import Any, Iterable

# Kinds that policy editors may see when they started them.
_POLICY_KINDS = frozenset(
    {
        "list.import",
        "pack.apply",
        "categories.send",
        "intel.refresh",
    }
)

_SERVICE_VISIBILITY = ("admin", "superadmin", "auditor")
_POLICY_VISIBILITY = ("admin", "superadmin", "auditor", "policy_editor")


def default_visibility_for_kind(kind: str) -> list[str]:
    if kind in _POLICY_KINDS:
        return list(_POLICY_VISIBILITY)
    return list(_SERVICE_VISIBILITY)


def normalize_roles(roles: Iterable[str] | None) -> set[str]:
    return {str(r).strip() for r in (roles or []) if str(r).strip()}


def caller_may_see(
    task: dict[str, Any],
    *,
    role: str | None = None,
    roles: Iterable[str] | None = None,
    user_id: str | None = None,
) -> bool:
    """Return whether the caller may see this task row.

    Rules (today's roles until W4-R / §4.3):
    - superadmin / admin / auditor: all tasks (visibility kept for future NOC/tech roles).
    - policy_editor: ``policy_editor`` in visibility AND started_by == caller.
    """
    role_set = normalize_roles(roles)
    if role:
        role_set.add(str(role).strip())
    if role_set & {"superadmin", "admin", "auditor"}:
        return True

    vis = {str(v).strip() for v in (task.get("visibility") or []) if str(v).strip()}
    started_by = str(task.get("started_by") or "").strip()
    uid = str(user_id or "").strip()

    if "policy_editor" in role_set:
        if "policy_editor" not in vis:
            return False
        return bool(uid) and started_by == uid
    # Unknown roles see nothing.
    return False


def filter_tasks_for_caller(
    tasks: Iterable[dict[str, Any]],
    *,
    roles: Iterable[str] | None,
    user_id: str | None,
) -> list[dict[str, Any]]:
    return [t for t in tasks if caller_may_see(t, roles=roles, user_id=user_id)]
