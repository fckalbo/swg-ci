"""W4-R R2 P1: ``soc_analyst`` must hit the same console Bearer binding checks as auditor.

Disabled / locked / stale-epoch local ``soc_analyst`` JWTs are refused with 401 on a
route the role can otherwise read — same answers as an auditor token. Role lists
must share one source so ``admin_identity`` cannot drift from ``auth.CONSOLE_ROLES``.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin as admin_mod
from sidecar.app import admin_identity as admin_identity_mod
from sidecar.app import auth as auth_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.jwt_tokens import issue_access_token
from sidecar.tests.fake_admin_users import account, session_env

_CASES = "/api/v1/cases?limit=1"


@pytest.fixture
def console_users(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    session_env(
        monkeypatch,
        tmp_path,
        [
            account("soc1", ["soc_analyst"], auth_epoch=1, auth_changed_at=0),
            account("aud1", ["auditor"], auth_epoch=1, auth_changed_at=0),
        ],
    )
    return database_mod.admin_users_collection


def _bearer(sub: str, roles: list[str], *, auth_epoch: int = 1) -> dict[str, str]:
    tok = issue_access_token(
        sub=sub,
        tenant_id="global",
        roles=roles,
        auth_epoch=auth_epoch,
        second_step=True,
    )
    return {"Authorization": f"Bearer {tok}"}


def test_console_role_lists_share_one_source() -> None:
    """Every allowlist must be the same frozenset as ``auth.CONSOLE_ROLES`` (no drift)."""
    assert "soc_analyst" in auth_mod.CONSOLE_ROLES
    assert admin_identity_mod._CONSOLE_ROLES is auth_mod.CONSOLE_ROLES
    assert admin_mod._ALLOWED_ADMIN_ROLES is auth_mod.CONSOLE_ROLES


@pytest.mark.parametrize(
    "mutate,expect_detail",
    [
        pytest.param(
            lambda docs: docs.__setitem__("disabled", True),
            "Account is locked",
            id="disabled",
        ),
        pytest.param(
            lambda docs: docs.update(auth_epoch=int(docs.get("auth_epoch") or 0) + 1),
            "Account changed since this token was issued; sign in again",
            id="stale-epoch",
        ),
    ],
)
def test_soc_analyst_bearer_refused_like_auditor(
    console_users, mutate, expect_detail: str
) -> None:
    """On a soc-readable route, a bad soc JWT is refused exactly like an auditor's."""
    soc_h = _bearer("soc1", ["soc_analyst"], auth_epoch=1)
    aud_h = _bearer("aud1", ["auditor"], auth_epoch=1)
    with TestClient(app_main.app) as client:
        assert client.get(_CASES, headers=soc_h).status_code == 200
        assert client.get(_CASES, headers=aud_h).status_code == 200

        mutate(console_users.docs["soc1"])
        mutate(console_users.docs["aud1"])

        rs = client.get(_CASES, headers=soc_h)
        ra = client.get(_CASES, headers=aud_h)
        assert ra.status_code == 401, ra.text
        assert ra.json().get("detail") == expect_detail
        assert rs.status_code == 401, rs.text
        assert rs.json().get("detail") == expect_detail


def test_soc_analyst_auth_check_is_soc_reader(console_users) -> None:
    """Session probe must accept soc_analyst (console hydrate), not only auditor."""
    soc_h = _bearer("soc1", ["soc_analyst"], auth_epoch=1)
    with TestClient(app_main.app) as client:
        r = client.get("/admin/auth-check", headers=soc_h)
        assert r.status_code == 200, r.text
        assert "soc_analyst" in (r.json().get("roles") or [])
