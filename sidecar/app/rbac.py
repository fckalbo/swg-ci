"""Canonical Admin API role matrix and FastAPI Depends factory."""

from typing import Callable

from fastapi import Depends, HTTPException, status

from .admin_identity import get_admin_identity
from .auth import Identity

_ADMIN_FULL_ROLES = frozenset({"admin", "superadmin"})


def principal_has_required_role(principal: Identity, required_role: str) -> bool:
    """Return whether ``principal.roles`` satisfies the Admin API ``required_role`` gate.

    Single source of truth for ``auth.require_role`` and all ``rbac.require_role`` imports.

    Virtual gates (not IdP role names):
    - ``soc_reader``: Activity / Logs / Data leaks / Cases reads (+ mark-reviewed);
      elevated | auditor | policy_editor | soc_analyst
    - ``admin_or_soc``: case annotate/assign/close and Safe browser history reads;
      elevated | soc_analyst
    """
    roles = {str(x).strip() for x in (principal.roles or []) if str(x).strip()}
    if "superadmin" in roles:
        return True
    if required_role == "superadmin":
        return "superadmin" in roles

    elevated = bool(roles & _ADMIN_FULL_ROLES)

    if required_role == "admin":
        return elevated
    if required_role == "policy_editor":
        return elevated or "policy_editor" in roles
    if required_role == "audit_reader":
        return elevated or "auditor" in roles
    if required_role == "auditor":
        return elevated or bool(roles & {"auditor", "policy_editor"})
    if required_role == "directory_reader":
        return elevated or bool(roles & {"auditor", "policy_editor"})
    if required_role == "soc_reader":
        return elevated or bool(roles & {"auditor", "policy_editor", "soc_analyst"})
    if required_role == "admin_or_soc":
        return elevated or "soc_analyst" in roles
    return required_role in roles


def require_role(required_role: str) -> Callable:
    """Depends factory: admin JWT (or legacy Basic→admin) must satisfy ``required_role``."""

    async def _checker(principal: Identity = Depends(get_admin_identity)) -> Identity:
        if not principal_has_required_role(principal, required_role):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )
        return principal

    return _checker
