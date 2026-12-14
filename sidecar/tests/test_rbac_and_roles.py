"""rbac.principal_has_required_role — all branches."""

from __future__ import annotations

import pytest

from sidecar.app.auth import Identity
from sidecar.app.rbac import principal_has_required_role


@pytest.mark.parametrize(
    "roles,required,expected",
    [
        (["superadmin"], "auditor", True),
        (["superadmin"], "policy_editor", True),
        (["auditor"], "auditor", True),
        (["policy_editor"], "auditor", True),
        (["policy_editor"], "policy_editor", True),
        (["auditor"], "policy_editor", False),
        (["policy_editor"], "directory_reader", True),
        (["admin"], "directory_reader", True),
        (["auditor"], "directory_reader", True),
        (["superadmin"], "directory_reader", True),
        (["viewer"], "directory_reader", False),
        ([], "auditor", False),
        (["custom"], "custom", True),
        (["custom"], "auditor", False),
        ([], "superadmin", False),
        (["superadmin"], "superadmin", True),
        (["admin"], "admin", True),
        (["policy_editor"], "admin", False),
        (["admin"], "policy_editor", True),
        (["admin"], "audit_reader", True),
        (["policy_editor"], "audit_reader", False),
        (["auditor"], "audit_reader", True),
    ],
)
def test_principal_has_required_role(roles: list[str], required: str, expected: bool) -> None:
    """Verify principal has required role."""
    p = Identity(tenant_id="t", user_id="u", claims={}, roles=roles)
    assert principal_has_required_role(p, required) is expected


def test_principal_has_required_role_empty_roles_custom() -> None:
    """Verify principal has required role empty roles custom."""
    p = Identity(tenant_id="t", user_id="u", claims={}, roles=[])
    assert principal_has_required_role(p, "viewer") is False
