"""W8 slice 2: the SWG_CONSOLE_W8 switch as a runtime setting (plan §4.10, §4.11; CTO W8 LEAD Q2, Q5).

- The state is read at call time from Redis key ``swg:console:w8`` (no restart). The value is JSON
  ``{"on": true|false, ...}``; ``on`` must be a real boolean.
- No stored value: the environment default applies (``SWG_CONSOLE_W8``), which ships off everywhere.
- Fails closed to the old console: Redis unreadable (no client, outage, open breaker, any error) or a
  malformed value means off, even when the environment default is on.
- ``GET`` / ``PUT /api/admin/console/switch``: superadmin only, API tokens refused, the change is
  audited as ``console.switch`` (started before the write; no change when the trail is down).
- Lite is frozen (founder): on the Lite pack the stored value is ignored and the PUT is refused. The pack
  is the sidecar's own rule (``modules.registry_loader.current_pack``): ``SWG_PACK``, else the ``lite``
  layout. Community also runs the ``lite`` layout, with ``SWG_PACK=community``, and keeps the switch.
- Rollback (§4.11): switching off hides the W8 routes again at once; saved layouts are kept and come
  back when it is switched on again.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest
import redis.exceptions
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app import admin_audit_chain
from sidecar.app import console_switch
from sidecar.app import database as database_mod
from sidecar.app.admin_identity import get_admin_identity
from sidecar.app.auth import Identity
from sidecar.app.redis_call import circuit_breaker
from sidecar.tests.test_w8c_dashboard_layout import env  # noqa: F401 (fixture)

FLAG = "SWG_CONSOLE_W8"
KEY = "swg:console:w8"


class _FakeRedis:
    def __init__(self, value: Any = None, *, fail_get: BaseException | None = None,
                 fail_set: BaseException | None = None) -> None:
        self.store: dict[str, Any] = {} if value is None else {KEY: value}
        self.fail_get = fail_get
        self.fail_set = fail_set
        self.gets = 0
        self.sets: list[tuple[str, Any]] = []

    async def get(self, key: str):
        self.gets += 1
        if self.fail_get is not None:
            raise self.fail_get
        return self.store.get(key)

    async def set(self, key: str, value: Any, *args: Any, **kwargs: Any):
        if self.fail_set is not None:
            raise self.fail_set
        self.sets.append((key, value))
        self.store[key] = value.encode("utf-8") if isinstance(value, str) else value
        return True


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv(FLAG, raising=False)
    monkeypatch.delenv("SWG_LAYOUT", raising=False)
    monkeypatch.delenv("SWG_PACK", raising=False)
    saved = (circuit_breaker.state, circuit_breaker.failure_count, circuit_breaker.last_failure_time,
             circuit_breaker.open_until)
    circuit_breaker._set_state(circuit_breaker.CLOSED)
    circuit_breaker.failure_count = 0
    circuit_breaker.last_failure_time = 0.0
    yield
    circuit_breaker.state, circuit_breaker.failure_count, circuit_breaker.last_failure_time, \
        circuit_breaker.open_until = saved
    circuit_breaker._set_state(saved[0])


@pytest.fixture
def audit(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []

    async def _append(coll, *, meta_coll, user_id, tenant_id, action, details):
        rows.append({"user_id": user_id, "action": action, "details": dict(details)})
        return {"seq": len(rows)}

    monkeypatch.setattr(admin_audit_chain, "append_admin_audit_entry", _append)
    monkeypatch.setattr(database_mod, "admin_audit_collection", object(), raising=False)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", object(), raising=False)
    return rows


def _redis(monkeypatch: pytest.MonkeyPatch, fake: _FakeRedis | None) -> _FakeRedis | None:
    monkeypatch.setattr(database_mod, "redis_client", fake, raising=False)
    return fake


def _stored(on: Any) -> bytes:
    return json.dumps({"on": on, "by": "root", "at": "2026-12-24T10:00:00Z"}).encode("utf-8")


def _app() -> FastAPI:
    app = FastAPI()
    app.include_router(console_switch.router)

    @app.get("/api/dashboard/trends/meta")  # a W8-only template, as mounted in the real app
    async def _w8_only() -> dict[str, bool]:
        return {"served": True}

    app.add_middleware(console_switch.ConsoleW8OffGate)
    return app


def _client(roles: list[str], *, user: str = "root", token: bool = False) -> TestClient:
    app = _app()
    claims: dict[str, Any] = {"api_token_id": "tok-1"} if token else {}
    uid = f"token:{user}" if token else user
    app.dependency_overrides[get_admin_identity] = lambda: Identity(
        tenant_id="global", user_id=uid, claims=claims, roles=list(roles)
    )
    return TestClient(app)


def _state(c: TestClient) -> Any:
    r = c.get("/api/user/console")
    assert r.status_code == 200, r.text
    return r.json()["w8"]


# --------------------------------------------------------------------------- reading the state


def test_shipped_default_is_off(monkeypatch) -> None:
    _redis(monkeypatch, _FakeRedis())
    assert _state(_client(["helpdesk"])) is False
    assert _client(["superadmin"]).get("/api/dashboard/trends/meta").status_code == 404


def test_no_stored_value_uses_the_environment_default(monkeypatch) -> None:
    _redis(monkeypatch, _FakeRedis())
    monkeypatch.setenv(FLAG, "1")
    assert _state(_client(["helpdesk"])) is True


def test_stored_on_turns_it_on_without_a_restart(monkeypatch) -> None:
    fake = _redis(monkeypatch, _FakeRedis())
    c = _client(["superadmin"])
    assert _state(c) is False
    assert c.get("/api/dashboard/trends/meta").status_code == 404
    fake.store[KEY] = _stored(True)  # the same app instance and process: no restart
    assert _state(c) is True
    r = c.get("/api/dashboard/trends/meta")
    assert r.status_code == 200 and r.json() == {"served": True}


def test_stored_off_wins_over_the_environment(monkeypatch) -> None:
    _redis(monkeypatch, _FakeRedis(_stored(False)))
    monkeypatch.setenv(FLAG, "1")
    c = _client(["superadmin"])
    assert _state(c) is False
    assert c.get("/api/dashboard/trends/meta").status_code == 404


@pytest.mark.parametrize("raw", [
    b"1", b"true", b"on", b"yes", b"", b"{}", b"[]", b"null", b'{"on": "true"}', b'{"on": 1}',
    b'{"on": null}', b'{"enabled": true}', b'[{"on": true}]', b"\xff\xfe\x00", b'{"on": true',
])
def test_a_malformed_stored_value_is_off_even_with_the_environment_on(monkeypatch, raw: bytes) -> None:
    _redis(monkeypatch, _FakeRedis(raw))
    monkeypatch.setenv(FLAG, "1")
    c = _client(["superadmin"])
    assert _state(c) is False
    assert c.get("/api/dashboard/trends/meta").status_code == 404


# Review w8-s12 P2: a stored value over 4 KiB is malformed (off), counted in bytes before any decode or
# json.loads, so a padded but valid document can neither turn the console on nor cost CPU per request.
CAP = 4096


def _padded(size: int, on: bool = True) -> bytes:
    """A valid ``{"on": ...}`` document of exactly ``size`` bytes."""
    base = {"on": on, "by": "root", "at": "2026-12-24T10:00:00Z", "pad": ""}
    room = size - len(json.dumps(base).encode("utf-8"))
    assert room >= 0
    raw = json.dumps({**base, "pad": "x" * room}).encode("utf-8")
    assert len(raw) == size
    return raw


@pytest.mark.parametrize("as_text", [False, True])
def test_a_stored_value_over_4_kib_is_malformed_and_off(monkeypatch, caplog, as_text: bool) -> None:
    raw = _padded(CAP + 1)
    _redis(monkeypatch, _FakeRedis(raw.decode("utf-8") if as_text else raw))
    monkeypatch.setenv(FLAG, "1")

    def _no_parse(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("an oversized value must be refused before json.loads")

    # Only console_switch's own json is replaced (the test client still parses responses).
    monkeypatch.setattr(console_switch, "json", SimpleNamespace(loads=_no_parse, dumps=json.dumps))
    c = _client(["superadmin"])
    with caplog.at_level("WARNING", logger=console_switch.logger.name):
        assert c.get("/api/admin/console/switch").json() == {"on": False, "source": "malformed", "available": True}
    assert _state(c) is False
    assert c.get("/api/dashboard/trends/meta").status_code == 404
    assert any("malformed" in r.getMessage() for r in caplog.records)


def test_a_huge_padded_value_is_off(monkeypatch) -> None:
    _redis(monkeypatch, _FakeRedis(_padded(512 * 1024)))
    monkeypatch.setenv(FLAG, "1")
    assert _state(_client(["superadmin"])) is False


def test_a_value_of_exactly_4_kib_is_still_read(monkeypatch) -> None:
    _redis(monkeypatch, _FakeRedis(_padded(CAP)))
    assert _state(_client(["superadmin"])) is True


def test_a_put_written_value_stays_well_under_the_cap_and_reads_on(monkeypatch, audit) -> None:
    fake = _redis(monkeypatch, _FakeRedis())
    c = _client(["superadmin"], user="u" * 256)  # a long account id still fits
    assert c.put("/api/admin/console/switch", json={"on": True}).status_code == 200
    written = fake.store[KEY]
    assert len(written if isinstance(written, bytes) else written.encode("utf-8")) < CAP // 4
    assert _state(c) is True


@pytest.mark.parametrize("error", [
    redis.exceptions.ConnectionError("refused"),
    redis.exceptions.TimeoutError("slow"),
    redis.exceptions.ResponseError("WRONGTYPE"),
    RuntimeError("bug"),
])
def test_redis_unreadable_is_off_even_with_the_environment_on(monkeypatch, error: BaseException) -> None:
    _redis(monkeypatch, _FakeRedis(fail_get=error))
    monkeypatch.setenv(FLAG, "1")
    c = _client(["superadmin"])
    assert _state(c) is False
    assert c.get("/api/dashboard/trends/meta").status_code == 404


def test_no_redis_client_is_off_even_with_the_environment_on(monkeypatch) -> None:
    _redis(monkeypatch, None)
    monkeypatch.setenv(FLAG, "1")
    assert _state(_client(["superadmin"])) is False


def test_an_open_redis_breaker_is_off(monkeypatch) -> None:
    fake = _redis(monkeypatch, _FakeRedis(_stored(True)))
    circuit_breaker._set_state(circuit_breaker.OPEN)
    circuit_breaker.open_until = 10**12
    assert _state(_client(["superadmin"])) is False
    assert fake.gets == 0


def test_the_gate_reads_redis_only_for_w8_only_paths(monkeypatch) -> None:
    fake = _redis(monkeypatch, _FakeRedis(_stored(True)))
    c = _client(["superadmin"])
    assert c.get("/no/such/path").status_code == 404
    assert fake.gets == 0
    assert c.get("/api/dashboard/trends/meta").status_code == 200
    assert fake.gets == 1


@pytest.mark.parametrize("layout,pack", [("lite", "community"), ("standard", None), ("ha", None), (None, None)])
def test_community_standard_and_ha_keep_the_switch(monkeypatch, audit, layout, pack) -> None:
    fake = _redis(monkeypatch, _FakeRedis())
    if layout:
        monkeypatch.setenv("SWG_LAYOUT", layout)
    if pack:
        monkeypatch.setenv("SWG_PACK", pack)
    c = _client(["superadmin"])
    assert c.put("/api/admin/console/switch", json={"on": True}).status_code == 200
    assert _state(c) is True and len(fake.sets) == 1


@pytest.mark.parametrize("layout,pack", [("lite", None), ("lite", "lite"), ("standard", "lite")])
def test_the_lite_pack_ignores_a_stored_value_and_refuses(monkeypatch, audit, layout, pack) -> None:
    fake = _redis(monkeypatch, _FakeRedis(_stored(True)))
    monkeypatch.setenv("SWG_LAYOUT", layout)
    if pack:
        monkeypatch.setenv("SWG_PACK", pack)
    c = _client(["superadmin"])
    assert _state(c) is False
    assert c.put("/api/admin/console/switch", json={"on": True}).status_code == 409
    assert fake.sets == [] and audit == []


def test_lite_ignores_a_stored_value(monkeypatch) -> None:
    _redis(monkeypatch, _FakeRedis(_stored(True)))
    monkeypatch.setenv("SWG_LAYOUT", "lite")
    c = _client(["superadmin"])
    assert _state(c) is False
    assert c.get("/api/dashboard/trends/meta").status_code == 404


# --------------------------------------------------------------------------- the superadmin route


def test_superadmin_reads_the_state_and_its_source(monkeypatch) -> None:
    _redis(monkeypatch, _FakeRedis())
    c = _client(["superadmin"])
    r = c.get("/api/admin/console/switch")
    assert r.status_code == 200, r.text
    assert r.json() == {"on": False, "source": "default", "available": True}
    _redis(monkeypatch, _FakeRedis(_stored(True)))
    assert c.get("/api/admin/console/switch").json() == {"on": True, "source": "stored", "available": True}
    _redis(monkeypatch, _FakeRedis(b"garbage"))
    assert c.get("/api/admin/console/switch").json() == {"on": False, "source": "malformed", "available": True}
    _redis(monkeypatch, _FakeRedis(fail_get=redis.exceptions.ConnectionError("x")))
    assert c.get("/api/admin/console/switch").json() == {"on": False, "source": "unreadable", "available": True}
    monkeypatch.setenv("SWG_LAYOUT", "lite")
    assert c.get("/api/admin/console/switch").json() == {"on": False, "source": "lite", "available": False}


def test_superadmin_switches_it_on_and_off_audited(monkeypatch, audit) -> None:
    fake = _redis(monkeypatch, _FakeRedis())
    c = _client(["superadmin"], user="root")
    r = c.put("/api/admin/console/switch", json={"on": True})
    assert r.status_code == 200, r.text
    assert r.json() == {"on": True, "source": "stored", "available": True}
    assert len(fake.sets) == 1 and fake.sets[0][0] == KEY
    stored = json.loads(fake.store[KEY])
    assert stored["on"] is True and stored["by"] == "root" and stored["at"]
    assert _state(c) is True
    assert [(a["action"], a["details"]["state"], a["details"]["to"], a["details"]["from"]) for a in audit] == [
        ("console.switch", "started", "on", "off"),
        ("console.switch", "completed", "on", "off"),
    ]
    assert all(a["user_id"] == "root" for a in audit)

    audit.clear()
    r = c.put("/api/admin/console/switch", json={"on": False})
    assert r.status_code == 200, r.text
    assert r.json() == {"on": False, "source": "stored", "available": True}
    assert _state(c) is False
    assert c.get("/api/dashboard/trends/meta").status_code == 404
    assert [(a["details"]["state"], a["details"]["to"], a["details"]["from"]) for a in audit] == [
        ("started", "off", "on"), ("completed", "off", "on"),
    ]


@pytest.mark.parametrize("roles", [["admin"], ["auditor"], ["policy_editor"], ["soc_analyst"], ["helpdesk"], []])
def test_only_a_superadmin_may_read_or_switch(monkeypatch, audit, roles) -> None:
    fake = _redis(monkeypatch, _FakeRedis())
    c = _client(roles, user="ana")
    assert c.get("/api/admin/console/switch").status_code == 403
    assert c.put("/api/admin/console/switch", json={"on": True}).status_code == 403
    assert fake.sets == [] and audit == []


def test_an_api_token_is_refused_even_as_superadmin(monkeypatch, audit) -> None:
    fake = _redis(monkeypatch, _FakeRedis())
    c = _client(["superadmin"], token=True)
    assert c.get("/api/admin/console/switch").status_code == 403
    assert c.put("/api/admin/console/switch", json={"on": True}).status_code == 403
    assert fake.sets == [] and audit == []


@pytest.mark.parametrize("body", [{"on": "true"}, {"on": 1}, {"on": None}, {}, {"enabled": True}, [True]])
def test_the_body_needs_a_real_boolean(monkeypatch, audit, body) -> None:
    fake = _redis(monkeypatch, _FakeRedis())
    r = _client(["superadmin"]).put("/api/admin/console/switch", json=body)
    assert r.status_code == 422, r.text
    assert fake.sets == [] and audit == []


def test_lite_refuses_the_switch(monkeypatch, audit) -> None:
    fake = _redis(monkeypatch, _FakeRedis())
    monkeypatch.setenv("SWG_LAYOUT", "lite")
    r = _client(["superadmin"]).put("/api/admin/console/switch", json={"on": True})
    assert r.status_code == 409, r.text
    assert r.json()["detail"]["code"] == "console_switch_not_on_lite"
    assert fake.sets == [] and audit == []


def test_no_change_when_the_admin_trail_is_down(monkeypatch) -> None:
    fake = _redis(monkeypatch, _FakeRedis())

    async def _down(*a: Any, **k: Any):
        raise RuntimeError("mongo down")

    monkeypatch.setattr(admin_audit_chain, "append_admin_audit_entry", _down)
    monkeypatch.setattr(database_mod, "admin_audit_collection", object(), raising=False)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", object(), raising=False)
    c = _client(["superadmin"])
    r = c.put("/api/admin/console/switch", json={"on": True})
    assert r.status_code == 503, r.text
    assert fake.sets == []
    assert _state(c) is False


def test_a_failed_redis_write_is_an_error_and_audited_failed(monkeypatch, audit) -> None:
    _redis(monkeypatch, _FakeRedis(fail_set=redis.exceptions.ConnectionError("refused")))
    c = _client(["superadmin"])
    r = c.put("/api/admin/console/switch", json={"on": True})
    assert r.status_code == 503, r.text
    assert [a["details"]["state"] for a in audit] == ["started", "failed"]
    assert _state(c) is False


# --------------------------------------------------------------------------- rollback (§4.11)


def test_rollback_keeps_saved_layouts(monkeypatch, audit, env) -> None:  # noqa: F811
    from sidecar.app.dashboard import routes as dash_routes

    _redis(monkeypatch, _FakeRedis())
    app = _app()
    app.include_router(dash_routes.router)
    who = {"roles": ["superadmin"]}
    app.dependency_overrides[get_admin_identity] = lambda: Identity(
        tenant_id="global", user_id="root", claims={}, roles=who["roles"]
    )
    c = TestClient(app)
    layout = {"dashboards": [{"id": "main", "name": "Main",
                              "widgets": [{"id": "health.strip", "size": "L", "order": 0}]}], "active": "main"}

    assert c.put("/api/admin/console/switch", json={"on": True}).status_code == 200
    r = c.put("/api/user/dashboard", json=layout)
    assert r.status_code == 200, r.text
    saved = dict(env["layouts"].docs)
    assert saved

    assert c.put("/api/admin/console/switch", json={"on": False}).status_code == 200
    assert c.get("/api/user/dashboard").status_code == 404
    assert _state(c) is False
    assert env["layouts"].docs == saved  # switching off deletes nothing

    assert c.put("/api/admin/console/switch", json={"on": True}).status_code == 200
    r = c.get("/api/user/dashboard")
    assert r.status_code == 200, r.text
    assert r.json()["source"] == "mine"
    assert [w["id"] for w in r.json()["dashboards"][0]["widgets"]] == ["health.strip"]
