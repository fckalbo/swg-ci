"""W6-R item 2 (founder ruling 2026-12-20, ledger L3141): a refused enrolment leaves one admin-trail row,
rate-limited, and the enrol answer never changes.

POST /pilot/enroll only (data :8010, Windows frozen baseline: status codes and bodies unchanged). A refusal
(licence, rate limit, bad/expired/revoked/used code, store down, no seats, race) writes one
``endpoint_enroll_refused`` row per (source address, reason) per hour: actor ``unknown``, the reason class,
the sanitised hostname, the source address and the code id when the code was recognised; never the code or
its hash, never a started/failed pair. At most ENROLL_REFUSAL_TRAIL_CAP_PER_HOUR rows a clock hour, then one
``endpoint_enroll_refused_suppressed`` row for that hour. Redis down: the in-process limiter keeps a
per-process share of the cap. A trail outage never turns a refusal into a 503.
"""

from __future__ import annotations

import hashlib
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import redis.exceptions
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from starlette.requests import Request

from sidecar.app import admin_audit_chain, audit_chain
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import redis_call as redis_call_mod
from sidecar.app.pilot import routes as pilot_routes
from sidecar.app.pilot import store as pilot_store
from sidecar.app.util.timezone import utc_now
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_audit_chain_verify_w2 import KEY, MemColl, MemMeta
from sidecar.tests.test_w4_ro_enroll_refusals import _FakeColl

BAD = "wrong-code-SECRET-0001"
EXPIRED = "expired-code-SECRET-02"
GOOD = "good-code-SECRET-0003"
REFUSED = "endpoint_enroll_refused"
SUPPRESSED = "endpoint_enroll_refused_suppressed"


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.strip().encode("utf-8")).hexdigest()


@pytest.fixture
def box(monkeypatch: pytest.MonkeyPatch):
    """A signed in-memory trail, a code store with one expired and one good code, a refusal store."""
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", False)
    trail, meta = MemColl(), MemMeta()
    monkeypatch.setattr(database_mod, "admin_audit_collection", trail)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(database_mod, "background_leader", False)
    now = utc_now()
    codes = _FakeColl(
        [
            {"code_id": "c-expired", "code_hash": _hash(EXPIRED), "tenant_id": "global", "revoked": False,
             "uses": 0, "max_uses": 5, "expires_at": now - timedelta(hours=1)},
            {"code_id": "c-good", "code_hash": _hash(GOOD), "tenant_id": "global", "revoked": False,
             "uses": 0, "max_uses": 500, "expires_at": now + timedelta(days=1)},
        ]
    )
    refusals = _FakeColl()
    monkeypatch.setattr(pilot_store, "_codes_coll", lambda: codes)
    monkeypatch.setattr(pilot_store, "_refusals_coll", lambda: refusals)
    monkeypatch.setattr(pilot_routes, "enforce_pilot_license", AsyncMock())
    monkeypatch.setattr(pilot_routes.store, "enforce_enroll_rate_limit", AsyncMock())
    # A Redis breaker opened by an earlier test must not move these tests onto the Redis-down path.
    monkeypatch.setattr(redis_call_mod, "circuit_breaker", type(redis_call_mod.circuit_breaker)())
    # Absent before W6-R: the tests then fail on their assertions, not in this fixture.
    reset = getattr(pilot_store, "_reset_in_process_refusal_trail_for_tests", None)
    if reset is not None:
        reset()
    yield SimpleNamespace(trail=trail, meta=meta, codes=codes, refusals=refusals)
    if reset is not None:
        reset()


def _req(ip: str) -> Request:
    return Request({"type": "http", "headers": [], "client": (ip, 50123)})


async def _enrol(ip: str, code: str = BAD, hostname: str = "pc-01"):
    try:
        return await pilot_routes.pilot_enroll(
            _req(ip), pilot_routes.EnrollBody(code=code, hostname=hostname, os="windows")
        )
    except HTTPException as exc:
        return exc


def _rows(trail: MemColl, action: str) -> list[dict]:
    return [r for r in trail.rows if r["action"] == action]


async def _assert_intact(box) -> None:
    rep = await audit_chain.verify_chain_report(box.trail, meta_coll=box.meta)
    assert (rep["status"], rep["ok"]) == ("intact", True), rep


def _is_bad_code_answer(exc) -> bool:
    return isinstance(exc, HTTPException) and (exc.status_code, exc.detail) == (
        400,
        "invalid or expired enrollment code",
    )


# ---------------------------------------------------------------- one row, never the code


@pytest.mark.asyncio
async def test_a_bad_code_leaves_one_refused_row_and_never_the_code(box) -> None:
    raw_host = "Evil\nPC-01\x1b[31m"
    exc = await _enrol("10.213.0.1", BAD, hostname=raw_host)
    assert _is_bad_code_answer(exc)
    assert [r["action"] for r in box.trail.rows] == [REFUSED]
    row = box.trail.rows[0]
    assert row["user_id"] == "unknown"
    assert row["tenant_id"] == "global"
    assert row["details"] == {
        "reason": "bad_code",
        "hostname": pilot_store.sanitize_refusal_hostname(raw_host),
        "source_ip": "10.213.0.1",
    }
    assert "\n" not in row["details"]["hostname"] and "\x1b" not in row["details"]["hostname"]
    blob = repr(box.trail.rows) + repr(box.meta.doc)
    assert BAD not in blob and _hash(BAD) not in blob
    # The refused-enrolment list keeps its own row, as before.
    assert [d["reason"] for d in box.refusals.docs] == ["bad_code"]
    await _assert_intact(box)


@pytest.mark.asyncio
async def test_a_recognised_code_names_its_code_id(box) -> None:
    exc = await _enrol("10.213.0.3", EXPIRED)
    assert _is_bad_code_answer(exc)
    (row,) = _rows(box.trail, REFUSED)
    assert row["details"]["reason"] == "expired_code"
    assert row["details"]["code_id"] == "c-expired"
    assert EXPIRED not in repr(box.trail.rows) and _hash(EXPIRED) not in repr(box.trail.rows)


# ---------------------------------------------------------------- rate limit: per (address, reason), cap


@pytest.mark.asyncio
async def test_a_burst_from_one_address_is_one_row_per_reason_per_hour(box, monkeypatch) -> None:
    redis = _RecordingRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    for _ in range(30):
        assert _is_bad_code_answer(await _enrol("10.213.0.2"))
    assert len(_rows(box.trail, REFUSED)) == 1
    # One key per (address, reason), set once with NX and a one-hour expiry.
    pair_sets = [c for c in redis.set_calls if "10.213.0.2" in c[0] and "bad_code" in c[0]]
    assert pair_sets and all(c[1:] == (3600, True) for c in pair_sets), redis.set_calls

    monkeypatch.setattr(
        pilot_routes.store,
        "enforce_enroll_rate_limit",
        AsyncMock(side_effect=PermissionError("enrollment rate limit exceeded")),
    )
    for _ in range(30):
        exc = await _enrol("10.213.0.2")
        assert (exc.status_code, exc.detail) == (429, "enrollment rate limit exceeded")
    assert [r["details"]["reason"] for r in box.trail.rows] == ["bad_code", "rate_limited"]
    assert [r["action"] for r in box.trail.rows] == [REFUSED, REFUSED]
    await _assert_intact(box)


@pytest.mark.asyncio
async def test_a_burst_from_many_addresses_is_capped_with_one_suppressed_row(box, monkeypatch) -> None:
    cap = pilot_store.ENROLL_REFUSAL_TRAIL_CAP_PER_HOUR
    assert 0 < cap <= 100
    for i in range(cap + 40):
        assert _is_bad_code_answer(await _enrol(f"10.214.{i // 200}.{i % 200}"))
    assert len(_rows(box.trail, REFUSED)) == cap
    (sup,) = _rows(box.trail, SUPPRESSED)
    assert sup["user_id"] == "unknown"
    assert sup["details"]["cap_per_hour"] == cap
    assert sup["details"]["limiter"] == "redis"
    assert "hostname" not in sup["details"] and "code_id" not in sup["details"]
    for i in range(20):
        assert _is_bad_code_answer(await _enrol(f"10.215.0.{i}"))
    assert len(box.trail.rows) == cap + 1, "nothing more after the suppressed row this hour"
    await _assert_intact(box)

    # The next clock hour has its own allowance.
    later = utc_now() + timedelta(hours=1)
    monkeypatch.setattr(pilot_store, "utc_now", lambda: later)
    for i in range(3):
        assert _is_bad_code_answer(await _enrol(f"10.216.0.{i}"))
    assert len(_rows(box.trail, REFUSED)) == cap + 3
    assert len(_rows(box.trail, SUPPRESSED)) == 1
    await _assert_intact(box)


# ---------------------------------------------------------------- Redis down: bounded in process


class _RecordingRedis(FakeRedis):
    def __init__(self) -> None:
        super().__init__()
        self.set_calls: list[tuple[str, int | None, bool]] = []

    async def set(self, key: str, value: str, ex=None, nx=False):
        self.set_calls.append((key, ex, nx))
        return await super().set(key, value, ex=ex, nx=nx)


class _DownRedis:
    async def set(self, *_a, **_k):
        raise redis.exceptions.ConnectionError("redis down")

    async def incr(self, *_a, **_k):
        raise redis.exceptions.ConnectionError("redis down")

    async def expire(self, *_a, **_k):
        raise redis.exceptions.ConnectionError("redis down")


@pytest.mark.asyncio
@pytest.mark.parametrize("down", ["no_client", "refusing"])
async def test_redis_down_keeps_the_trail_bounded_in_process(box, monkeypatch, down: str) -> None:
    monkeypatch.setattr(database_mod, "redis_client", None if down == "no_client" else _DownRedis())
    monkeypatch.setattr(config_mod, "GUNICORN_WORKERS", 2)
    cap = pilot_store.ENROLL_REFUSAL_TRAIL_CAP_PER_HOUR
    share = max(1, cap // 2)  # each worker process keeps its share of the hour's cap
    for _ in range(20):
        assert _is_bad_code_answer(await _enrol("10.217.0.1"))
    assert len(_rows(box.trail, REFUSED)) == 1
    for i in range(cap + 40):
        assert _is_bad_code_answer(await _enrol(f"10.218.{i // 200}.{i % 200}"))
    assert len(_rows(box.trail, REFUSED)) == share
    (sup,) = _rows(box.trail, SUPPRESSED)
    assert sup["details"]["cap_per_hour"] == share
    assert sup["details"]["limiter"] == "in_process"
    assert len(box.trail.rows) == share + 1
    await _assert_intact(box)


# ---------------------------------------------------------------- the answer never changes


def _app() -> FastAPI:
    app = FastAPI()
    app.include_router(pilot_routes.router)
    return app


# Today's answers (93acfa94), byte for byte: the frozen Windows agent reads them.
ANSWERS = {
    "bad_code": (400, b'{"detail":"invalid or expired enrollment code"}'),
    "licence": (402, b'{"detail":{"code":"LICENSE_EXPIRED","message":"Licence expired"}}'),
    "rate_limited": (429, b'{"detail":"enrollment rate limit exceeded"}'),
    "store_down": (503, b'{"detail":"MongoDB not available"}'),
    "no_seats": (402, b'{"detail":{"code":"SEAT_LIMIT","message":"seat limit reached"}}'),
}


def _refusal(monkeypatch: pytest.MonkeyPatch, case: str) -> dict:
    body = {"code": BAD, "hostname": "pc-01", "os": "windows"}
    if case == "licence":
        monkeypatch.setattr(
            pilot_routes,
            "enforce_pilot_license",
            AsyncMock(side_effect=HTTPException(status_code=402, detail={"code": "LICENSE_EXPIRED", "message": "Licence expired"})),
        )
    elif case == "rate_limited":
        monkeypatch.setattr(
            pilot_routes.store,
            "enforce_enroll_rate_limit",
            AsyncMock(side_effect=PermissionError("enrollment rate limit exceeded")),
        )
    elif case == "store_down":
        monkeypatch.setattr(pilot_store, "_codes_coll", lambda: None)
    elif case == "no_seats":
        body["code"] = GOOD
        monkeypatch.setattr(pilot_routes.store, "enroll_device", AsyncMock(side_effect=PermissionError("seat limit reached")))
    return body


@pytest.mark.parametrize("case", list(ANSWERS))
def test_each_refusal_answers_as_before_and_leaves_one_refused_row(box, monkeypatch, case: str) -> None:
    body = _refusal(monkeypatch, case)
    with TestClient(_app()) as client:
        r = client.post("/pilot/enroll", json=body)
    assert (r.status_code, r.content) == ANSWERS[case]
    (row,) = _rows(box.trail, REFUSED)
    assert row["details"]["reason"] == case
    assert row["user_id"] == "unknown" and "state" not in row["details"]
    assert BAD not in repr(box.trail.rows) and GOOD not in repr(box.trail.rows)
    if case == "no_seats":
        # The code was usable, so the device-enrol change had started: its started/failed pair is unchanged.
        assert [(x["action"], x["details"].get("state")) for x in box.trail.rows] == [
            ("endpoint_enroll", "started"), (REFUSED, None), ("endpoint_enroll", "failed"),
        ]
    else:
        assert len(box.trail.rows) == 1


@pytest.mark.parametrize("case", ["bad_code", "licence", "rate_limited", "store_down"])
def test_a_trail_outage_never_changes_a_refusal_answer(box, monkeypatch, case: str) -> None:
    """The original W2-G bug: the trail written before the code check turned a refusal into a 503.
    no_seats is not here: a usable code starts the guarded device-enrol change, which (W2-G, unchanged)
    makes no change and answers 503 when its started row cannot be written."""
    body = _refusal(monkeypatch, case)

    async def _trail_down(*_a, **_k):
        raise RuntimeError("trail down")

    monkeypatch.setattr(admin_audit_chain, "append_admin_audit_entry", _trail_down)
    with TestClient(_app()) as client:
        r = client.post("/pilot/enroll", json=body)
    assert (r.status_code, r.content) == ANSWERS[case]
    assert box.trail.rows == []
    # The refused-enrolment list is written independently of the trail.
    assert len(box.refusals.docs) == 1


def test_a_body_error_writes_nothing(box) -> None:
    with TestClient(_app()) as client:
        r = client.post("/pilot/enroll", json={"code": "short", "hostname": "pc-01", "os": "windows"})
    assert r.status_code == 422
    assert box.trail.rows == [] and box.refusals.docs == []


@pytest.mark.asyncio
async def test_a_good_code_enrol_is_unchanged(box, monkeypatch) -> None:
    from sidecar.app.pilot import software_signing

    monkeypatch.setattr(
        pilot_routes.store,
        "enroll_device",
        AsyncMock(return_value={"device_id": "dev-1", "token_gen": 1, "enrollment_code_id": "c-good",
                                "hostname": "pc-01", "os": "windows"}),
    )
    monkeypatch.setattr(pilot_routes, "issue_pilot_device_token", lambda **_: "device-tok")
    pin = {"ca_sha256": "aa" * 32, "box_key_sha256": "bb" * 32}
    monkeypatch.setattr(software_signing, "appliance_pin", AsyncMock(return_value=pin))
    resp = await _enrol("10.213.9.9", GOOD)
    assert resp == {
        "device_id": "dev-1",
        "device_token": "device-tok",
        "tenant_id": "global",
        "status": "active",
        "appliance_pin": pin,
    }
    assert [(r["action"], r["details"]["state"]) for r in box.trail.rows] == [
        ("endpoint_enroll", "started"),
        ("endpoint_enroll", "completed"),
    ]
    assert box.refusals.docs == []
    await _assert_intact(box)
