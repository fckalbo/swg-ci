"""W9-4 ruling R3c: the provider's console role mappings follow the provider.

1. ``DELETE /admin/identity/broker`` removes every console role mapping stored with that provider
   (every tenant), inside the guarded delete (audited; trail down changes nothing). Re-creating the
   same alias does not bring the old rows back (design §4.1: "removes the provider and its
   mappings").
2. The page's honesty text states the private-CA obligation: where the CA goes and that Keycloak
   needs a restart (``stack-restart``) (design §8, Q4).
3. A mapping save refuses a provider that is not the configured alias (none configured, another
   alias, or one being removed); the store down is 503. Removing a stale row stays possible.
"""

from __future__ import annotations

import json

import pytest

from sidecar.app import database as database_mod
from sidecar.tests.test_w9_4_broker_routes import (  # noqa: F401 — the fixture
    ALIAS,
    BODY,
    BROKER,
    _capture_trail,
    _configured,
    box,
)

MAP = "/api/v1/admin/identity/console-role-map"
KEY = "swg:identity:console_role_map:{tenant}"
TENANT = "t-acme"  # the tenant of the minted superadmin token


def _rows(tenant: str = TENANT) -> list[dict]:
    raw = database_mod.redis_client.kv.get(KEY.format(tenant=tenant))
    return json.loads(raw) if raw else []


def _seed(tenant: str, rows: list[dict]) -> None:
    database_mod.redis_client.kv[KEY.format(tenant=tenant)] = json.dumps(rows)


def _map(box, group: str, role: str = "soc_analyst", provider: str | None = ALIAS):
    body = {"group": group, "role": role}
    if provider is not None:
        body["provider"] = provider
    return box["client"].put(MAP, headers=box["superadmin"], json=body)


LOCAL = {"group": "Helpdesk", "role": "helpdesk"}
OTHER = {"group": "x", "role": "auditor", "provider": "old-idp", "label": "old-idp/x"}


def _corp(group: str) -> dict:
    return {"group": group, "role": "soc_analyst", "provider": ALIAS, "label": f"{ALIAS}/{group}"}


# --- 1. Delete removes the provider's mappings ---


def test_delete_removes_every_mapping_of_the_provider_in_every_tenant(box) -> None:
    _configured(box)
    assert _map(box, "Engineers").status_code == 200
    _seed(TENANT, _rows() + [LOCAL, OTHER])
    _seed("tenant-b", [_corp("SOC"), LOCAL])

    assert box["client"].delete(BROKER, headers=box["superadmin"]).status_code == 200

    assert [r for r in _rows() if r.get("provider") == ALIAS] == []
    assert LOCAL in _rows() and OTHER in _rows()
    assert _rows("tenant-b") == [LOCAL]


def test_recreating_the_same_alias_does_not_revive_old_rows(box) -> None:
    _configured(box)
    assert _map(box, "Engineers", role="admin").status_code == 200
    assert box["client"].delete(BROKER, headers=box["superadmin"]).status_code == 200
    # The apply finished: the provider is gone and the same alias can be set up again.
    box["client"].post(f"{BROKER}/apply", headers=box["superadmin"])
    r = box["client"].put(BROKER, headers=box["superadmin"], json=BODY)
    assert r.status_code == 200, r.text[:300]

    assert [r for r in _rows() if r.get("provider") == ALIAS] == []
    got = box["client"].get(MAP, headers=box["superadmin"]).json()
    assert all(m.get("provider") != ALIAS for m in got["mappings"] + got["superadmin_mappings"])


def test_the_delete_row_in_the_trail_counts_the_removed_mappings(box, monkeypatch) -> None:
    _configured(box)
    assert _map(box, "Engineers").status_code == 200
    assert _map(box, "SOC").status_code == 200
    rows = _capture_trail(monkeypatch)
    assert box["client"].delete(BROKER, headers=box["superadmin"]).status_code == 200
    done = [d for a, d in rows if a == "admin_keycloak_broker" and d.get("op") == "delete" and d.get("state") == "completed"]
    assert len(done) == 1 and done[0].get("mappings_removed") == 2, rows


def test_trail_down_removes_no_mapping(box, monkeypatch) -> None:
    _configured(box)
    assert _map(box, "Engineers").status_code == 200
    before = _rows()

    async def _down(*_a, **_k):
        raise RuntimeError("mongo down")

    monkeypatch.setattr("sidecar.app.admin_audit_chain.append_admin_audit_entry", _down)
    assert box["client"].delete(BROKER, headers=box["superadmin"]).status_code == 503
    assert _rows() == before


def test_mapping_store_down_keeps_the_provider(box, monkeypatch) -> None:
    """The mappings go first: if they cannot, nothing is deleted (no provider-less orphan rows
    waiting for the same alias to come back)."""
    _configured(box)
    stored = box["coll"].dump()
    monkeypatch.setattr(database_mod, "redis_client", None)
    r = box["client"].delete(BROKER, headers=box["superadmin"])
    assert r.status_code == 503, r.text[:300]
    assert box["coll"].dump() == stored


# --- 2. Private CA obligation (Q4) ---


def test_honesty_states_the_private_ca_folder_and_the_restart(box) -> None:
    text = box["client"].get(BROKER, headers=box["superadmin"]).json()["honesty"]
    assert "/var/lib/amastan/keycloak-truststore" in text
    assert "restart" in text.lower() and "stack-restart" in text


# --- 3. A mapping names the configured provider only ---


def test_mapping_a_provider_needs_one_configured(box) -> None:
    r = _map(box, "Engineers")
    assert r.status_code == 422, r.text[:300]
    assert _rows() == []


def test_mapping_another_alias_is_refused(box) -> None:
    _configured(box)
    r = _map(box, "Engineers", provider="other-idp")
    assert r.status_code == 422, r.text[:300]
    assert "company sign-in provider" in r.json()["detail"]
    assert _rows() == []
    assert _map(box, "Engineers").status_code == 200
    assert _map(box, "Helpdesk", role="helpdesk", provider=None).status_code == 200


def test_mapping_a_provider_being_removed_is_refused(box) -> None:
    _configured(box)
    assert box["client"].delete(BROKER, headers=box["superadmin"]).status_code == 200
    assert _map(box, "Engineers").status_code == 422
    assert [r for r in _rows() if r.get("provider")] == []


def test_mapping_with_the_broker_store_down_is_503(box, monkeypatch) -> None:
    _configured(box)
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda _name: None)
    assert _map(box, "Engineers").status_code == 503
    assert _rows() == []


def test_a_stale_row_of_another_alias_can_still_be_removed(box) -> None:
    _configured(box)
    _seed(TENANT, [OTHER])
    r = box["client"].request("DELETE", MAP, headers=box["superadmin"], json={"group": "x", "provider": "old-idp"})
    assert r.status_code == 200, r.text[:300]
    assert _rows() == []


@pytest.mark.parametrize("provider", [None, ""])
def test_local_rows_need_no_provider(box, provider) -> None:
    body = {"group": "Helpdesk", "role": "helpdesk"}
    if provider is not None:
        body["provider"] = provider
    assert box["client"].put(MAP, headers=box["superadmin"], json=body).status_code == 200


# --- Ruling R3d item 1: the purge reads strictly (a read or parse error keeps the provider) ---


def _failing_role_map_reads(monkeypatch, redis) -> None:
    real_get = redis.get

    async def get(key):
        if str(key).startswith(KEY.format(tenant="")):
            raise ConnectionError("redis blip")
        return await real_get(key)

    monkeypatch.setattr(redis, "get", get)


def test_purge_read_error_is_503_and_the_provider_and_rows_stay(box, monkeypatch) -> None:
    _configured(box)
    assert _map(box, "Engineers").status_code == 200
    stored, rows = box["coll"].dump(), _rows()
    redis = database_mod.redis_client
    _failing_role_map_reads(monkeypatch, redis)
    r = box["client"].delete(BROKER, headers=box["superadmin"])
    assert r.status_code == 503, r.text[:300]
    assert box["coll"].dump() == stored
    assert json.loads(redis.kv[KEY.format(tenant=TENANT)]) == rows


def test_purge_of_unreadable_rows_is_503_and_the_provider_stays(box) -> None:
    _configured(box)
    stored = box["coll"].dump()
    database_mod.redis_client.kv[KEY.format(tenant="tenant-b")] = "{not json"
    r = box["client"].delete(BROKER, headers=box["superadmin"])
    assert r.status_code == 503, r.text[:300]
    assert box["coll"].dump() == stored
    assert database_mod.redis_client.kv[KEY.format(tenant="tenant-b")] == "{not json"


# --- Ruling R3d item 2: a mapping PUT racing the DELETE leaves no provider row ---


def test_a_put_racing_the_delete_leaves_no_provider_row(monkeypatch) -> None:
    """The PUT reads the configured alias (still "corp"), then the read is slow; meanwhile the
    DELETE purges and saves the removal. Without one lock around the alias check + write and the
    purge + save, the PUT writes a row after the purge, which re-creating the alias would revive."""
    import asyncio

    from sidecar.app.identity import console_role_map as crm
    from sidecar.tests.conftest import FakeRedis

    redis = FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    state = {"alias": ALIAS}

    async def configured(_tenant):
        seen = state["alias"]  # read now, answered late (a slow store)
        await asyncio.sleep(0.2)
        return seen

    monkeypatch.setattr(crm, "broker_configured_alias", configured)

    async def save_removal():
        state["alias"] = None
        return None

    async def put():
        try:
            await crm.upsert_mapping(
                tenant_id="global", group="Engineers", role="admin", actor="root", provider=ALIAS
            )
        except ValueError:
            pass  # refused after the delete: also fine

    async def delete():
        await asyncio.sleep(0.05)  # the PUT is already reading the alias
        await crm.remove_provider_mappings(ALIAS, then=save_removal)

    async def race():
        await asyncio.gather(put(), delete())

    asyncio.run(race())
    assert state["alias"] is None
    raw = redis.kv.get("swg:identity:console_role_map:global")
    rows = json.loads(raw) if raw else []
    assert [r for r in rows if r.get("provider") == ALIAS] == [], rows


def test_the_role_map_lock_is_released(monkeypatch) -> None:
    import asyncio

    from sidecar.app.identity import console_role_map as crm
    from sidecar.tests.conftest import FakeRedis

    redis = FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)

    async def configured(_tenant):
        return ALIAS

    monkeypatch.setattr(crm, "broker_configured_alias", configured)

    async def two_writes():
        await crm.upsert_mapping(tenant_id="global", group="A", role="admin", actor="root", provider=ALIAS)
        await crm.upsert_mapping(tenant_id="global", group="B", role="auditor", actor="root")
        assert await crm.remove_provider_mappings(ALIAS) == 1

    asyncio.run(asyncio.wait_for(two_writes(), timeout=2))
    assert not [k for k in redis.kv if "lock" in k], redis.kv.keys()


# --- Ruling R3e: fencing. A writer that lost its lock token (TTL expired) writes nothing ---


def _ttl_redis():
    """conftest FakeRedis with real key expiry and one slow role-map write (for tenant-b)."""
    import asyncio
    import time

    from sidecar.tests.conftest import FakeRedis

    class TTLRedis(FakeRedis):
        def __init__(self) -> None:
            super().__init__()
            self.expiry: dict[str, float] = {}
            self.slow_key: str | None = None

        def _expire(self, key) -> None:
            at = self.expiry.get(key)
            if at is not None and time.monotonic() >= at:
                self.kv.pop(key, None)
                self.expiry.pop(key, None)

        async def get(self, key):
            self._expire(key)
            return await super().get(key)

        async def set(self, key, value, ex=None, nx=False):
            if key == self.slow_key:
                self.slow_key = None
                await asyncio.sleep(0.3)
            self._expire(key)
            ok = await super().set(key, value, ex=ex, nx=nx)
            if ok:
                if ex:
                    self.expiry[key] = time.monotonic() + ex
                else:
                    self.expiry.pop(key, None)
            return ok

    return TTLRedis()


def _orphans(redis, state) -> list[dict]:
    """Provider rows stored while the provider is no longer configured (re-creating would revive)."""
    if state["alias"] is not None:
        return []
    out = []
    for key, raw in redis.kv.items():
        if key.startswith(KEY.format(tenant="")):
            out += [r for r in json.loads(raw) if r.get("provider") == ALIAS]
    return out


def test_a_delete_that_lost_its_lock_does_not_save_and_a_retry_cleans_up(monkeypatch) -> None:
    """The reviewer's demo: the purge outlives the lock TTL, a PUT takes the lock after expiry and
    writes a row (the provider is still configured). The DELETE then sees its token is gone and does
    not save (503): the provider stays, so nothing is orphaned; the retry purges and saves."""
    import asyncio

    from sidecar.app.identity import console_role_map as crm

    redis = _ttl_redis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(crm, "_WRITE_LOCK_TTL_SECONDS", 0.1)
    state = {"alias": ALIAS}

    async def configured(_tenant):
        return state["alias"]

    monkeypatch.setattr(crm, "broker_configured_alias", configured)
    _seed_kv = {"global": [_corp("Old")], "tenant-b": [_corp("SOC")]}
    for tenant, rows in _seed_kv.items():
        redis.kv[KEY.format(tenant=tenant)] = json.dumps(rows)
    redis.slow_key = KEY.format(tenant="tenant-b")  # the purge's second write outlives the TTL

    async def save_removal():
        state["alias"] = None

    outcome: dict[str, object] = {}

    async def delete():
        try:
            await crm.remove_provider_mappings(ALIAS, then=save_removal)
            outcome["delete"] = "saved"
        except RuntimeError as exc:
            outcome["delete"] = str(exc)

    async def put():
        await asyncio.sleep(0.15)  # after the TTL: the lock is free again
        await crm.upsert_mapping(tenant_id="global", group="Engineers", role="admin", actor="root", provider=ALIAS)

    async def race():
        await asyncio.gather(delete(), put())

    asyncio.run(race())
    assert outcome["delete"] != "saved", "the DELETE saved after losing its lock"
    assert state["alias"] == ALIAS, "the provider must stay until a DELETE that holds the lock"
    assert _orphans(redis, state) == []

    # The operator retries: the PUT's row goes, the removal is saved, nothing is left to revive.
    asyncio.run(crm.remove_provider_mappings(ALIAS, then=save_removal))
    assert state["alias"] is None
    assert _orphans(redis, state) == []


def test_a_put_that_lost_its_lock_writes_nothing(monkeypatch) -> None:
    """The PUT's alias check outlives the TTL; a DELETE takes the lock after expiry, purges and saves.
    The PUT then sees its token is gone and writes nothing."""
    import asyncio

    from sidecar.app.identity import console_role_map as crm

    redis = _ttl_redis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(crm, "_WRITE_LOCK_TTL_SECONDS", 0.1)
    state = {"alias": ALIAS}

    async def configured(_tenant):
        seen = state["alias"]
        await asyncio.sleep(0.3)  # a slow store read, longer than the TTL
        return seen

    monkeypatch.setattr(crm, "broker_configured_alias", configured)

    async def save_removal():
        state["alias"] = None

    outcome: dict[str, object] = {}

    async def put():
        try:
            await crm.upsert_mapping(tenant_id="global", group="Engineers", role="admin", actor="root", provider=ALIAS)
            outcome["put"] = "written"
        except RuntimeError as exc:
            outcome["put"] = str(exc)

    async def delete():
        await asyncio.sleep(0.15)
        await crm.remove_provider_mappings(ALIAS, then=save_removal)

    async def race():
        await asyncio.gather(put(), delete())

    asyncio.run(race())
    assert state["alias"] is None
    assert outcome["put"] != "written"
    assert _orphans(redis, state) == []
