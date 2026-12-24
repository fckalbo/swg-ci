"""W9-4: brokered groups are namespaced ``<alias>/<group>``; brokered users get no direct roles.

Failing first on 6c46734a. Design: docs/design/w9-4-idp-broker.md §4.3, threat model T1-T3, T8.
Round 2 adds: Q3 (no superadmin from any brokered group), idp_groups size caps, exact code points.

A brokered sign-in is recognised by the verified claim ``identity_provider`` (Keycloak broker session
note, admin-ui mapper) and its upstream groups arrive in ``idp_groups``. The existing LDAP mapping
tests (test_w4r_console_role_map.py) stay unchanged.
"""

from __future__ import annotations

import asyncio

import pytest

from sidecar.app import database as database_mod
from sidecar.app.identity import console_role_map as crm
from sidecar.tests.test_w4r_console_role_map import _FakeRedis

ALIAS = "corp"
ALIAS_CLAIM = "identity_provider"
BROKER_GROUPS_CLAIM = "idp_groups"


@pytest.fixture
def store(monkeypatch: pytest.MonkeyPatch) -> _FakeRedis:
    redis = _FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)

    # Design seam (§4.3): async (tenant, alias) -> bool, backed by the broker store in the code phase.
    async def _enabled(_tenant: str, alias: str) -> bool:
        return alias == ALIAS

    monkeypatch.setattr(crm, "broker_provider_enabled", _enabled, raising=False)

    # R3c: a provider row names the configured provider (seam backed by the broker store).
    async def _configured_alias(_tenant: str) -> str | None:
        return ALIAS

    monkeypatch.setattr(crm, "broker_configured_alias", _configured_alias, raising=False)
    return redis


def _brokered(*, groups=None, idp_groups=None, alias=ALIAS, **extra) -> dict:
    claims = {"sub": "kc-shadow-1", "tenant_id": "global", ALIAS_CLAIM: alias}
    if groups is not None:
        claims["groups"] = list(groups)
    if idp_groups is not None:
        claims[BROKER_GROUPS_CLAIM] = list(idp_groups) if isinstance(idp_groups, (list, tuple)) else idp_groups
    claims.update(extra)
    return claims


def _map(group: str, role: str, provider: str | None = None) -> dict:
    kwargs = {"tenant_id": "global", "group": group, "role": role, "actor": "root", "confirm_superadmin": False}
    if provider is not None:
        kwargs["provider"] = provider
    return asyncio.run(crm.upsert_mapping(**kwargs))


def _roles(claims: dict) -> list[str]:
    return asyncio.run(crm.effective_console_roles(claims))


def test_brokered_groups_never_match_a_local_group(store) -> None:
    """Collision (T2): a brokered token whose groups are ["admins"] gets no role mapped for the
    local group "admins", whichever claim carries them."""
    _map("admins", "admin")
    assert _roles(_brokered(groups=["admins"], idp_groups=["admins"])) == []


def test_brokered_group_matches_its_namespaced_mapping(store) -> None:
    row = _map("admins", "soc_analyst", provider=ALIAS)
    assert row["provider"] == ALIAS
    assert row["label"] == "corp/admins"
    assert _roles(_brokered(idp_groups=["admins"])) == ["soc_analyst"]


def test_brokered_group_match_is_exact_case(store) -> None:
    """T3: upstream "Admins" is not "admins" (local LDAP matching stays case-insensitive)."""
    _map("admins", "soc_analyst", provider=ALIAS)
    assert _roles(_brokered(idp_groups=["Admins"])) == []
    assert _roles(_brokered(idp_groups=["/admins"])) == []


def test_local_group_named_like_a_brokered_one_gets_nothing(store) -> None:
    """T3: a local/LDAP group literally named "corp/admins" never reaches a provider mapping."""
    _map("admins", "soc_analyst", provider=ALIAS)
    local = {"sub": "ldap-user-1", "tenant_id": "global", "groups": ["corp/admins", "admins"]}
    assert _roles(local) == []


def test_upstream_groups_ignored_without_the_provider_claim(store) -> None:
    """T7: idp_groups on a token without identity_provider (a shadow user signing in locally, or an
    attribute set by hand) count for nothing."""
    _map("admins", "soc_analyst", provider=ALIAS)
    claims = {"sub": "kc-shadow-1", "tenant_id": "global", BROKER_GROUPS_CLAIM: ["admins"]}
    assert _roles(claims) == []


def test_other_provider_alias_gets_nothing(store) -> None:
    _map("admins", "soc_analyst", provider=ALIAS)
    assert _roles(_brokered(alias="other", idp_groups=["admins"])) == []


def test_disabled_provider_gets_nothing(store, monkeypatch: pytest.MonkeyPatch) -> None:
    """Disabling (or deleting) the provider in the console ends brokered roles at the next re-check."""
    _map("admins", "soc_analyst", provider=ALIAS)

    async def _off(_tenant: str, _alias: str) -> bool:
        return False

    monkeypatch.setattr(crm, "broker_provider_enabled", _off, raising=False)
    assert _roles(_brokered(idp_groups=["admins"])) == []


def test_brokered_user_gets_no_direct_realm_roles(store) -> None:
    """T1/T8: realm roles on a brokered token (imported upstream, or set on the shadow user in
    Keycloak) give nothing; only <alias>/<group> mappings do."""
    claims = _brokered(
        idp_groups=[],
        realm_access={"roles": ["superadmin", "admin", "offline_access"]},
        roles=["admin"],
    )
    assert _roles(claims) == []


def test_brokered_realm_roles_do_not_add_to_mapped_roles(store) -> None:
    _map("analysts", "soc_analyst", provider=ALIAS)
    claims = _brokered(idp_groups=["analysts"], realm_access={"roles": ["superadmin"]})
    assert _roles(claims) == ["soc_analyst"]


# --- Round 2: Q3 no superadmin from any brokered group ---


def test_brokered_mapping_to_superadmin_refused_even_with_confirm(store) -> None:
    with pytest.raises(ValueError, match="superadmin"):
        asyncio.run(
            crm.upsert_mapping(
                tenant_id="global",
                group="admins",
                role="superadmin",
                actor="root",
                confirm_superadmin=True,
                provider=ALIAS,
            )
        )


def test_stored_brokered_superadmin_row_grants_nothing(store) -> None:
    """A row written by hand (or by an older build) still never gives superadmin to a brokered user."""
    import json

    store.kv["swg:identity:console_role_map:global"] = json.dumps(
        [
            {"group": "admins", "role": "superadmin", "provider": ALIAS, "superadmin_confirmed": True},
            {"group": "analysts", "role": "soc_analyst", "provider": ALIAS},
        ]
    )
    assert _roles(_brokered(idp_groups=["admins", "analysts"])) == ["soc_analyst"]


def test_route_refuses_brokered_superadmin_mapping(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    from unittest.mock import AsyncMock

    from fastapi.testclient import TestClient

    from sidecar.app import main as app_main
    from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

    _patch_lifespan_deps(monkeypatch)
    redis = _FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())

    async def _guarded(request, *, user_id, tenant_id, action, started_details, perform, completed_details=None):
        return await perform()

    monkeypatch.setattr("sidecar.app.identity.console_role_map.guarded_admin_change", _guarded)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"], sub="root")
    with TestClient(app_main.app) as client:
        r = client.put(
            "/api/v1/admin/identity/console-role-map",
            json={"group": "admins", "role": "superadmin", "confirm_superadmin": True, "provider": ALIAS},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 422, r.text[:300]
    assert "superadmin" not in redis.kv.get("swg:identity:console_role_map:global", "")


# --- Round 2: idp_groups size caps (fail closed) and exact code points ---


def test_idp_groups_over_200_entries_gives_nothing(store) -> None:
    _map("admins", "soc_analyst", provider=ALIAS)
    groups = [f"g{i}" for i in range(200)] + ["admins"]
    assert len(groups) == 201
    assert _roles(_brokered(idp_groups=groups)) == []


def test_idp_groups_at_200_entries_still_maps(store) -> None:
    _map("admins", "soc_analyst", provider=ALIAS)
    groups = [f"g{i}" for i in range(199)] + ["admins"]
    assert _roles(_brokered(idp_groups=groups)) == ["soc_analyst"]


def test_idp_groups_with_an_oversize_entry_gives_nothing(store) -> None:
    _map("admins", "soc_analyst", provider=ALIAS)
    assert _roles(_brokered(idp_groups=["admins", "x" * 257])) == []


def test_idp_groups_not_a_list_gives_nothing(store) -> None:
    _map("admins", "soc_analyst", provider=ALIAS)
    assert _roles(_brokered(idp_groups="admins")) == []
    assert _roles(_brokered(idp_groups=["admins", 7])) == []


@pytest.mark.parametrize("lookalike", ["admіns", "ａdmins", "admins​", "ADMINS"])
def test_lookalike_group_names_do_not_match(store, lookalike) -> None:
    """P4: exact code points, no case folding, no Unicode normalisation."""
    _map("admins", "soc_analyst", provider=ALIAS)
    assert _roles(_brokered(idp_groups=[lookalike])) == []
