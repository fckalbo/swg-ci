"""W7 AS-2: POST /pilot/activity/events, the endpoint activity ingest (appliance side).

Design ``reports/w7-endpoint-activity-plan.md`` §3.7, §3.10, §6.3 (SC-T01..T09, T11, T13, T15). The body
and the answer are the ``events`` section of the wire contract
(``pilot-connector/internal/activity/testdata/contract_v1.json``), read from the repo, never copied.
Synthetic events only.
"""

from __future__ import annotations

import copy
import json
import logging
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from sidecar.app import config as config_mod
from sidecar.tests import activity_test_fakes as F

EV = F.EVENTS


@pytest.fixture
def env(monkeypatch, tmp_path):
    e = F.make_env(monkeypatch, tmp_path)
    yield e
    from sidecar.app.endpoint_activity import cache

    cache.clear()


def _rows(env) -> list[dict]:
    return env.colls["endpoint_activity"].docs


# ---------------------------------------------------------------- the contract


def test_limits_are_the_contract_limits() -> None:
    from sidecar.app.pilot import activity_routes as ar

    lim = EV["limits"]
    assert (ar.MAX_EVENTS, ar.MAX_BYTES, ar.MIN_INTERVAL_SECONDS, ar.MAX_ROWS_PER_HOUR, ar.MAX_PATH, ar.MAX_NAME) == (
        lim["max_events"], lim["max_bytes"], lim["min_interval_seconds"], lim["max_rows_per_hour"],
        lim["max_path"], lim["max_name"],
    )
    assert EV["route"] == "POST /pilot/activity/events"
    assert list(ar.Batch.model_fields) == EV["batch_fields"]
    assert list(ar.Event.model_fields) == EV["event_fields"]
    assert list(ar.Program.model_fields) == EV["program_fields"]
    assert list(ar.File.model_fields) == EV["file_fields"]


def test_contract_example_batch_is_stored_and_answered_as_the_contract_says(env) -> None:
    with F.client() as c:
        resp = F.post(c, F.batch())
    assert resp.status_code == 200, resp.text
    assert resp.json() == EV["example_answer"]
    assert list(resp.json()) == list(EV["example_answer"])
    rows = _rows(env)
    assert len(rows) == 2
    prog = next(r for r in rows if r["kind"] == "program_start")
    usb = next(r for r in rows if r["kind"] == "file_usb_write")
    for r in rows:
        assert r["tenant_id"] == F.TENANT and r["device_id"] == "dev-1" and r["hostname"] == "PC-01"
        assert r["person"] == "example\\user.one" and r["user_sid"] == F.SID_ONE
        assert isinstance(r["occurred_at_box"], datetime) and r["occurred_at_box"].tzinfo is not None
        assert r["skew_s"] == 0 and r["received_at"] >= r["occurred_at_box"]
    assert "file" not in prog and prog["program"]["name"] == "example.exe"
    assert "program" not in usb and usb["file"]["dest_class"] == "usb"


# ---------------------------------------------------------------- SC-T01 device token


@pytest.mark.parametrize(
    "case",
    ["no_token", "not_a_jwt", "other_key", "revoked_device", "old_generation", "unknown_device"],
)
def test_sc_t01_bad_token_is_401_and_stores_nothing(env, case: str) -> None:
    body = F.batch()
    with F.client() as c:
        if case == "no_token":
            resp = c.post("/pilot/activity/events", json=body)
        elif case == "not_a_jwt":
            resp = c.post("/pilot/activity/events", json=body, headers={"Authorization": "Bearer x.y.z"})
        elif case == "other_key":
            resp = F.post(c, body, key=F.OTHER_PRIVATE_PEM)
        elif case == "revoked_device":
            resp = F.post(c, body, device_id="dev-revoked")
        elif case == "old_generation":
            resp = F.post(c, body, device_id="dev-gen2", gen=1)
        else:
            resp = F.post(c, body, device_id="dev-nobody")
    assert resp.status_code == 401, resp.text
    assert _rows(env) == []


# ---------------------------------------------------------------- SC-T02 the body


def _unknown_batch_field(b):
    b["extra"] = 1


def _unknown_event_field(b):
    b["events"][0]["command_line"] = "x"


def _unknown_program_field(b):
    b["events"][0]["program"]["parent"] = "x"


def _unknown_sensor_field(b):
    b["sensor"]["keys_seen"] = 1


def _both_details(b):
    b["events"][0]["file"] = copy.deepcopy(b["events"][1]["file"])


def _too_many(b):
    b["events"] = [F.event() for _ in range(EV["limits"]["max_events"] + 1)]


def _path_too_long(b):
    b["events"][0]["program"]["path"] = "C:\\" + "a" * EV["limits"]["max_path"]


def _bad_kind(b):
    b["events"][0]["kind"] = "keystrokes"


def _naive_time(b):
    b["events"][0]["occurred_at"] = "2027-01-12T09:14:58.120"


def _string_number(b):
    b["events"][0]["seq"] = "18234"


@pytest.mark.parametrize(
    "mutate",
    [_unknown_batch_field, _unknown_event_field, _unknown_program_field, _unknown_sensor_field, _both_details,
     _too_many, _path_too_long, _bad_kind, _naive_time, _string_number],
)
def test_sc_t02_body_outside_the_contract_is_422(env, mutate) -> None:
    body = F.batch()
    mutate(body)
    with F.client() as c:
        resp = F.post(c, body)
    assert resp.status_code == 422, resp.text
    assert _rows(env) == []
    # The input (a path, an account) is never echoed back.
    assert "user.one" not in resp.text and "example.exe" not in resp.text


def test_sc_t02_the_422_names_contract_fields_only_never_a_key_the_pc_sent(env) -> None:
    events = [F.event(), F.event()]
    events[0]["C:\\Users\\someone\\secret.docx"] = 1  # a key name is input too
    events[1]["user_sid"] = 1105
    with F.client() as c:
        resp = F.post(c, F.batch(events))
    assert resp.status_code == 422, resp.text
    errors = resp.json()["detail"]["errors"]
    assert {"loc": ["events", "0", "?"], "type": "extra_forbidden"} in errors
    assert {"loc": ["events", "1", "user_sid"], "type": "string_type"} in errors
    assert "secret.docx" not in resp.text and "someone" not in resp.text


def test_sc_t02_body_over_256_kib_is_422(env) -> None:
    body = F.batch()
    body["boot_id"] = "x"
    raw = json.dumps(body).encode()
    raw = raw[:-1] + b" " * (EV["limits"]["max_bytes"] - len(raw) + 1) + b"}"
    assert len(raw) == EV["limits"]["max_bytes"] + 1
    with F.client() as c:
        resp = F.post(c, raw)
    assert resp.status_code == 422, resp.text
    assert _rows(env) == []


def test_sc_t02_exactly_200_events_is_taken(env) -> None:
    with F.client() as c:
        resp = F.post(c, F.batch([F.event() for _ in range(EV["limits"]["max_events"])]))
    assert resp.status_code == 200, resp.text
    assert resp.json()["accepted"] == EV["limits"]["max_events"]


# ---------------------------------------------------------------- SC-T03 TLS listener only


@pytest.mark.parametrize("strict", [True, False])
def test_sc_t03_refused_on_the_enrol_port_even_for_a_valve_device_and_strict_off(env, monkeypatch, strict) -> None:
    monkeypatch.setattr(config_mod, "PILOT_HTTP_STRICT", strict)
    monkeypatch.setattr(config_mod, "PILOT_HTTP_VALVE_DEVICES", frozenset({"dev-1"}))
    with F.client(F.guarded_ingest_app(), port=8001) as c:
        resp = F.post(c, F.batch(), headers={"Host": "192.0.2.10:8443", "X-Forwarded-Port": "8443",
                                              "X-Forwarded-Proto": "https"})
    assert resp.status_code == 404, resp.text  # past the guards (valve), refused by the route itself
    assert _rows(env) == []


def test_sc_t03_refused_on_the_management_port_whatever_the_headers_say(env) -> None:
    with F.client(F.guarded_ingest_app(), port=8000) as c:
        resp = F.post(c, F.batch(), headers={"X-Forwarded-Port": "8443", "X-Forwarded-Proto": "https"})
    assert resp.status_code == 404, resp.text
    assert _rows(env) == []


def test_sc_t03_route_itself_refuses_any_port_but_the_tls_listener(env) -> None:
    """Without the guards in front: the route reads the socket port itself."""
    for port in (8001, 8000, 8010, 8443):
        with F.client(port=port) as c:
            assert F.post(c, F.batch()).status_code == 404, port
    with F.client(F.guarded_ingest_app(), port=8002) as c:
        assert F.post(c, F.batch()).status_code == 200
    assert len(_rows(env)) == 2


def test_sc_t03_no_tls_port_configured_refuses_everywhere(env, monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 0)
    with F.client(port=8002) as c:
        assert F.post(c, F.batch()).status_code == 404
    assert _rows(env) == []


def test_metric_prefix_counts_the_activity_route() -> None:
    from sidecar.app import enrol_jwt_guard

    assert "/pilot/activity" in enrol_jwt_guard._METRIC_PREFIXES
    assert enrol_jwt_guard._metric_path("/pilot/activity/events") == "/pilot/activity"


def test_router_is_mounted_on_the_control_plane() -> None:
    from sidecar.app import main as app_main
    from sidecar.app.pilot import activity_routes

    assert ("control", activity_routes.router) in app_main.ROUTER_GROUPS
    paths = {(m, r.path) for r in activity_routes.router.routes for m in getattr(r, "methods", ()) or ()}
    assert paths == {("POST", "/pilot/activity/events")}


# ---------------------------------------------------------------- SC-T04 idempotent


def test_sc_t04_same_batch_twice_is_one_row_per_event(env) -> None:
    body = F.batch()
    with F.client() as c:
        first = F.post(c, body)
        F.reset_limits(env)
        second = F.post(c, body)
    assert first.json() == {"accepted": 2, "duplicates": 0, "refused_not_enabled": 0}
    assert second.status_code == 200
    assert second.json() == {"accepted": 0, "duplicates": 2, "refused_not_enabled": 0}
    assert len(_rows(env)) == 2
    assert len({(r["tenant_id"], r["device_id"], r["event_id"]) for r in _rows(env)}) == 2


def test_sc_t04_an_event_twice_in_one_batch_is_one_row(env) -> None:
    ev = F.event()
    with F.client() as c:
        resp = F.post(c, F.batch([ev, copy.deepcopy(ev)]))
    assert resp.json() == {"accepted": 1, "duplicates": 1, "refused_not_enabled": 0}
    assert len(_rows(env)) == 1


def test_sc_t04_writes_with_set_on_insert_on_the_unique_key(env, monkeypatch) -> None:
    seen = []
    coll = env.colls["endpoint_activity"]
    real = coll.bulk_write

    async def _spy(ops, ordered=True, **k):
        seen.extend(ops)
        return await real(ops, ordered=ordered, **k)

    monkeypatch.setattr(coll, "bulk_write", _spy)
    with F.client() as c:
        F.post(c, F.batch())
    assert seen
    for op in seen:
        assert set(op._filter) == {"tenant_id", "device_id", "event_id"}
        assert set(op._doc) == {"$setOnInsert"} and op._upsert is True


def test_sc_t04_unique_index_is_made_at_start(monkeypatch) -> None:
    import asyncio
    from unittest.mock import AsyncMock, MagicMock

    from sidecar.app import database as db

    made: dict[str, list] = {}

    class _Coll(F.Coll):
        async def create_index(self, keys, **kw):
            made.setdefault(self.name, []).append((keys, kw))
            return await super().create_index(keys, **kw)

    cols: dict[str, F.Coll] = {}

    class _DB:
        def __getitem__(self, name):
            return cols.setdefault(name, _Coll(name))

    class _Client:
        admin = MagicMock(command=AsyncMock())

        def __getitem__(self, name):
            return _DB()

    import motor.motor_asyncio as motor_aio

    monkeypatch.setattr(motor_aio, "AsyncIOMotorClient", MagicMock(return_value=_Client()))
    monkeypatch.setattr("sidecar.app.rbi.migrations.migrate_legacy_rbi_session_ids", AsyncMock(return_value=0))
    saved = {k: getattr(db, k) for k in dir(db) if k.endswith("_collection") or k == "mongo_client"}
    try:
        asyncio.run(db.init_mongo())
    finally:
        for k, v in saved.items():
            setattr(db, k, v)
    calls = made.get("endpoint_activity") or []
    keys = [(list(k) if isinstance(k, list) else k, kw) for k, kw in calls]
    assert ([("tenant_id", 1), ("device_id", 1), ("event_id", 1)], {"unique": True, "name": "tenant_device_event_unique"}) in keys
    for want in (
        [("tenant_id", 1), ("person", 1), ("occurred_at_box", -1)],
        [("tenant_id", 1), ("device_id", 1), ("occurred_at_box", -1)],
        [("tenant_id", 1), ("program.sha256", 1)],
        [("tenant_id", 1), ("file.sha256", 1)],
    ):
        assert any(k == want for k, _kw in keys), want
    ttl = [kw for k, kw in keys if k == [("occurred_at_box", 1)]]
    assert ttl and ttl[0]["expireAfterSeconds"] == 30 * 86400


# ---------------------------------------------------------------- SC-T05..T07 times and retention


def test_sc_t05_late_rows_inside_the_retention_are_accepted(env) -> None:
    now = datetime.now(timezone.utc)
    late = F.event(occurred=now - timedelta(days=20))
    with F.client() as c:
        resp = F.post(c, F.batch([late]))
    assert resp.json() == {"accepted": 1, "duplicates": 0, "refused_not_enabled": 0}
    (row,) = _rows(env)
    assert abs((row["occurred_at_box"] - (now - timedelta(days=20))).total_seconds()) < 5


@pytest.mark.parametrize("saved,days_ago,kept", [(30, 31, False), (30, 29, True), (7, 8, False), (7, 6, True)])
def test_sc_t06_rows_older_than_the_retention_are_dropped(env, saved, days_ago, kept) -> None:
    F.save_retention(env, saved)
    now = datetime.now(timezone.utc)
    with F.client() as c:
        resp = F.post(c, F.batch([F.event(occurred=now - timedelta(days=days_ago))]))
    # Counted as handled, so the agent may commit it (accepted + duplicates + refused == events).
    assert resp.json() == {"accepted": 1, "duplicates": 0, "refused_not_enabled": 0}
    assert len(_rows(env)) == (1 if kept else 0)


TOO_OLD_METRIC = "swg_endpoint_activity_events_too_old_total"


def _too_old_count() -> float:
    from prometheus_client import REGISTRY

    return REGISTRY.get_sample_value(TOO_OLD_METRIC) or 0.0


def test_too_old_events_are_counted_by_a_metric_and_answered_as_accepted(env) -> None:
    """Contract v1 has no answer field for them: the answer counts them as accepted (so the agent
    commits them) and the box counts them in a metric, counts only (no label)."""
    from prometheus_client import REGISTRY

    before = _too_old_count()
    now = datetime.now(timezone.utc)
    events = [F.event(occurred=now - timedelta(days=40)), F.event(occurred=now - timedelta(days=60)), F.event()]
    with F.client() as c:
        resp = F.post(c, F.batch(events))
    assert resp.json() == {"accepted": 3, "duplicates": 0, "refused_not_enabled": 0}
    assert len(_rows(env)) == 1
    assert _too_old_count() == before + 2
    (family,) = [m for m in REGISTRY.collect() if m.name == TOO_OLD_METRIC.removesuffix("_total")]
    assert [s.labels for s in family.samples if s.name == TOO_OLD_METRIC] == [{}]


def test_too_old_metric_does_not_move_for_events_kept_refused_or_duplicated(env) -> None:
    before = _too_old_count()
    ev = F.event()
    with F.client() as c:
        F.post(c, F.batch([ev, dict(ev), F.event(sid=F.SID_TWO, account=F.ACCOUNT_TWO)]))
    assert _too_old_count() == before


def test_sc_t07_pc_clock_13_hours_behind_is_corrected(env) -> None:
    now = datetime.now(timezone.utc)
    behind = timedelta(hours=13, minutes=54)
    pc_now = now - behind
    ev = F.event(occurred=pc_now - timedelta(minutes=5))
    with F.client() as c:
        F.post(c, F.batch([ev], sent_at=pc_now))
    (row,) = _rows(env)
    assert abs(row["skew_s"] - behind.total_seconds()) < 5
    assert abs((row["occurred_at_box"] - (now - timedelta(minutes=5))).total_seconds()) < 5
    assert row["occurred_at"] < row["occurred_at_box"]  # the agent's own time is kept as sent
    assert row["occurred_at_box"] <= row["last_at"] <= row["received_at"]


def test_sc_t07_a_small_skew_is_not_corrected(env) -> None:
    now = datetime.now(timezone.utc)
    ev = F.event(occurred=now - timedelta(minutes=5))
    with F.client() as c:
        F.post(c, F.batch([ev], sent_at=now - timedelta(seconds=90)))
    (row,) = _rows(env)
    assert row["skew_s"] == 0
    assert abs((row["occurred_at_box"] - (now - timedelta(minutes=5))).total_seconds()) < 2


def test_sc_t07_a_time_in_the_future_is_clamped_to_received_at(env) -> None:
    now = datetime.now(timezone.utc)
    ev = F.event(occurred=now + timedelta(hours=1))  # within 120 s of skew: not corrected, only clamped
    with F.client() as c:
        F.post(c, F.batch([ev], sent_at=now))
    (row,) = _rows(env)
    assert row["occurred_at_box"] == row["received_at"] == row["last_at"]


def test_sc_t07_box_times_clamp_to_90_days_and_order_last_at() -> None:
    from sidecar.app.endpoint_activity import store

    recv = datetime(2027, 1, 12, 9, 0, tzinfo=timezone.utc)
    occ, last, skew = store.box_times(recv - timedelta(days=200), recv - timedelta(days=300), recv, recv)
    assert occ == recv - timedelta(days=90) and last == occ and skew == 0
    occ, last, skew = store.box_times(recv - timedelta(hours=1), recv, recv - timedelta(seconds=121), recv)
    assert skew == 121 and occ == recv - timedelta(hours=1) + timedelta(seconds=121) and last == recv
    occ, _last, skew = store.box_times(recv, recv, recv - timedelta(seconds=120), recv)
    assert skew == 0 and occ == recv


# ---------------------------------------------------------------- SC-T08 enabled now


def test_sc_t08_a_user_not_enabled_now_is_dropped_and_counted(env) -> None:
    evs = [F.event(sid=F.SID_ONE, account=F.ACCOUNT_ONE), F.event(sid=F.SID_TWO, account=F.ACCOUNT_TWO),
           F.event(sid=F.SID_THREE, account=F.ACCOUNT_THREE)]
    with F.client() as c:
        resp = F.post(c, F.batch(evs))
    assert resp.json() == {"accepted": 2, "duplicates": 0, "refused_not_enabled": 1}
    assert {r["user_sid"] for r in _rows(env)} == {F.SID_ONE, F.SID_THREE}


def test_sc_t08_group_turned_off_refuses_the_late_rows(env) -> None:
    from sidecar.app import endpoint_switches

    with F.client() as c:
        assert F.post(c, F.batch([F.event()])).json()["accepted"] == 1
        import asyncio

        asyncio.run(endpoint_switches.set_key_paths(F.TENANT, "activity", {f"groups.{F.GROUP_SID}.on": False}))
        F.reset_limits(env)
        resp = F.post(c, F.batch([F.event()]))
    assert resp.json() == {"accepted": 0, "duplicates": 0, "refused_not_enabled": 1}
    assert len(_rows(env)) == 1


@pytest.mark.parametrize(
    "sid,account,session",
    [
        ("S-1-5-18", "NT AUTHORITY\\SYSTEM", 2),
        (F.SID_ONE, F.ACCOUNT_ONE, 0),
        ("S-1-5-21-9-9-9-9999", "PC-01\\user.one", 2),  # a local account named like a directory user
        (F.SID_FOUR, F.ACCOUNT_FOUR, 2),  # disabled in the directory
    ],
)
def test_sc_t08_service_session_0_local_and_disabled_users_are_refused(env, sid, account, session) -> None:
    with F.client() as c:
        resp = F.post(c, F.batch([F.event(sid=sid, account=account, session_id=session)]))
    assert resp.json() == {"accepted": 0, "duplicates": 0, "refused_not_enabled": 1}
    assert _rows(env) == []


def _user_one_without_a_sid(env) -> None:
    """user.one (Finance) synced with no SID: matched by its sAMAccountName (``sam_names``) only."""
    from sidecar.app.directory_sync import store as dstore

    (snap,) = env.colls[dstore.SNAPSHOT_COLLECTION].docs
    (one,) = [u for u in snap["users"] if u["object_guid"] == "g-one"]
    one["sid"] = ""


def _set_hostname(env, how: str) -> None:
    (dev,) = [d for d in env.colls["pilot_endpoints"].docs if d["device_id"] == "dev-1"]
    if how == "missing":
        dev.pop("hostname")
    else:
        dev["hostname"] = {"empty": "", "whitespace": "  \t "}[how]


@pytest.mark.parametrize("how", ["empty", "whitespace", "missing"])
def test_sc_t08_unknown_hostname_refuses_a_local_account_on_the_sam_name_path(env, how) -> None:
    """Review P2 (AS-2): with no hostname the local-account check cannot run, so ``MACHINE\\sam`` of a
    SID-less directory user is refused (counted as refused), never stored as that person."""
    _user_one_without_a_sid(env)
    _set_hostname(env, how)
    evs = [F.event(sid="S-1-5-21-9-9-9-9999", account="PC-01\\user.one"),
           F.event(sid="S-1-5-21-9-9-9-9999", account=F.ACCOUNT_ONE)]
    with F.client() as c:
        resp = F.post(c, F.batch(evs))
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"accepted": 0, "duplicates": 0, "refused_not_enabled": 2}
    assert _rows(env) == []


@pytest.mark.parametrize("how", ["empty", "whitespace", "missing"])
def test_sc_t08_unknown_hostname_still_takes_a_directory_sid(env, how) -> None:
    """The refusal is on the name path only: a SID the directory gave is the person whatever the host."""
    _user_one_without_a_sid(env)
    _set_hostname(env, how)
    with F.client() as c:
        resp = F.post(c, F.batch([F.event(sid=F.SID_THREE, account=F.ACCOUNT_THREE)]))
    assert resp.json() == {"accepted": 1, "duplicates": 0, "refused_not_enabled": 0}
    assert [r["user_sid"] for r in _rows(env)] == [F.SID_THREE]


def test_sc_t08_known_hostname_takes_the_sam_name_of_a_sid_less_directory_user(env) -> None:
    _user_one_without_a_sid(env)
    with F.client() as c:
        resp = F.post(c, F.batch([F.event(sid="S-1-5-21-9-9-9-9999", account=F.ACCOUNT_ONE),
                                  F.event(sid="S-1-5-21-9-9-9-9999", account="PC-01\\user.one")]))
    assert resp.json() == {"accepted": 1, "duplicates": 0, "refused_not_enabled": 1}
    assert [r["person"] for r in _rows(env)] == ["example\\user.one"]


@pytest.mark.parametrize("hostname", ["", "   ", None, "."])
def test_sam_name_match_needs_a_known_hostname(hostname) -> None:
    from sidecar.app.endpoint_activity.policy import EnabledPeople

    people = EnabledPeople(sam_names={"user.one"})
    for account in ("PC-01\\user.one", "EXAMPLE\\user.one"):
        assert people.matches({"sid": "S-1-5-21-9-9-9-9999", "account": account}, hostname=hostname) is False
    assert people.matches({"sid": "S-1-5-21-9-9-9-9999", "account": "EXAMPLE\\user.one"}, hostname="PC-01") is True


def test_answer_always_adds_up_to_the_events(env) -> None:
    now = datetime.now(timezone.utc)
    dup = F.event()
    evs = [dup, copy.deepcopy(dup), F.event(sid=F.SID_TWO, account=F.ACCOUNT_TWO),
           F.event(occurred=now - timedelta(days=60)), F.event(kind="file_sync_write")]
    with F.client() as c:
        ans = F.post(c, F.batch(evs)).json()
    assert ans["accepted"] + ans["duplicates"] + ans["refused_not_enabled"] == len(evs)


# ---------------------------------------------------------------- SC-T09..T11 off


def _assert_off(resp) -> None:
    assert resp.status_code == 403, resp.text
    detail = resp.json()["detail"]
    assert detail["code"] == EV["example_off_answer"]["code"] == "ACTIVITY_OFF"


def test_sc_t09_box_off_is_403_activity_off(env) -> None:
    env.colls["endpoint_switches"].docs = [F.switch_doc(box_on=False)]
    with F.client() as c:
        _assert_off(F.post(c, F.batch()))
    assert _rows(env) == []


def test_sc_t09_no_switch_document_is_off(env) -> None:
    env.colls["endpoint_switches"].docs = []
    with F.client() as c:
        _assert_off(F.post(c, F.batch()))


def test_sc_t10_install_flag_0_is_403(env, monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "AMASTAN_ACTIVITY_SENSOR_ALLOWED", False, raising=False)
    with F.client() as c:
        _assert_off(F.post(c, F.batch()))
    assert _rows(env) == []


def test_sc_t11_licence_without_the_feature_is_403(env) -> None:
    env.lic["value"] = F.ctx(["category_blocking", "dlp_scanning"])
    with F.client() as c:
        _assert_off(F.post(c, F.batch()))
    assert _rows(env) == []


def test_off_wins_over_a_bad_body(env) -> None:
    env.colls["endpoint_switches"].docs = [F.switch_doc(box_on=False)]
    with F.client() as c:
        _assert_off(F.post(c, b"{not json"))


# ---------------------------------------------------------------- SC-T13 never in a backup


def test_sc_t13_backup_manifest_excludes_endpoint_activity() -> None:
    from sidecar.app import backup_api
    from sidecar.app.endpoint_activity import store

    never = getattr(backup_api, "NEVER_IN_BACKUP", None)
    assert never is not None, "backup_api.NEVER_IN_BACKUP (AS-10) is missing: the store is not excluded by name"
    assert store.COLLECTION == "endpoint_activity"
    assert store.COLLECTION in never


# ---------------------------------------------------------------- SC-T15 rate limit


def test_sc_t15_second_batch_inside_the_interval_is_429_with_retry_after(env) -> None:
    with F.client() as c:
        assert F.post(c, F.batch()).status_code == 200
        resp = F.post(c, F.batch())
    assert resp.status_code == 429, resp.text
    assert 1 <= int(resp.headers["Retry-After"]) <= EV["limits"]["min_interval_seconds"]
    assert len(_rows(env)) == 2


def test_sc_t15_rate_limit_is_per_device(env) -> None:
    with F.client() as c:
        assert F.post(c, F.batch()).status_code == 200
        resp = F.post(c, F.batch([F.event(sid=F.SID_THREE, account=F.ACCOUNT_THREE)]), device_id="dev-2")
    assert resp.status_code == 200


def test_sc_t15_more_than_5000_rows_an_hour_is_429(env) -> None:
    limit = EV["limits"]["max_rows_per_hour"]
    with F.client() as c:
        for i in range(limit // 200):
            env.redis.windows = {k: v for k, v in env.redis.windows.items() if ":rows:" in k}
            assert F.post(c, F.batch([F.event() for _ in range(200)])).status_code == 200, i
        env.redis.windows = {k: v for k, v in env.redis.windows.items() if ":rows:" in k}
        resp = F.post(c, F.batch([F.event()]))
    assert resp.status_code == 429, resp.text
    assert int(resp.headers["Retry-After"]) > EV["limits"]["min_interval_seconds"]
    assert len(_rows(env)) == limit


def test_sc_t15_limiter_down_fails_closed_with_retry_after(env) -> None:
    env.redis.down = True
    with F.client() as c:
        resp = F.post(c, F.batch())
    assert resp.status_code == 503, resp.text
    # The limiter itself refuses: not a later Redis read that happens to be down too.
    assert resp.json()["detail"]["code"] == "RATE_LIMIT_UNAVAILABLE", resp.text
    assert int(resp.headers["Retry-After"]) >= 1
    assert _rows(env) == []


# ---------------------------------------------------------------- store and policy failures


def test_store_down_is_503_and_claims_nothing(env) -> None:
    env.colls["endpoint_activity"].fail = True
    with F.client() as c:
        resp = F.post(c, F.batch())
    assert resp.status_code == 503 and int(resp.headers["Retry-After"]) >= 1
    assert "accepted" not in resp.text


def test_directory_unreadable_is_503_not_a_guess(env) -> None:
    from sidecar.app.directory_sync import store as dstore

    env.colls[dstore.SNAPSHOT_COLLECTION].fail = True
    with F.client() as c:
        resp = F.post(c, F.batch())
    assert resp.status_code == 503, resp.text
    assert _rows(env) == []


# ---------------------------------------------------------------- logs carry counts only


def test_logs_carry_counts_only(env, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    bad = F.batch()
    bad["events"][0]["oops"] = 1
    now = datetime.now(timezone.utc)
    with F.client() as c:
        F.post(c, F.batch([F.event(), F.event(sid=F.SID_TWO, account=F.ACCOUNT_TWO),
                           F.event(occurred=now - timedelta(days=50))]))
        F.reset_limits(env)
        F.post(c, bad)
        F.reset_limits(env)
        env.colls["endpoint_activity"].fail = True
        F.post(c, F.batch())
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "2 accepted (1 older than the retention, not kept), 0 duplicates, 1 refused (not enabled)" in text
    for secret in (F.SID_ONE, F.SID_TWO, "user.one", "user.two", "EXAMPLE", "example.exe", "%PROGRAMFILES%",
                   "report.xlsx", "0000000000000000000000000000000000000000000000000000000000000001", "PC-01",
                   "store down"):
        assert secret not in text, secret
    assert not [r for r in caplog.records if r.exc_info], "a traceback carries raw messages"


def test_no_text_names_a_country_or_its_law() -> None:
    """MARKETS: no product text, error or log line names a country or a country's law."""
    files = [F.REPO / "sidecar/app/pilot/activity_routes.py"] + sorted((F.REPO / "sidecar/app/endpoint_activity").glob("*.py"))
    blob = "\n".join(p.read_text() for p in files).lower()
    for word in ("gdpr", "rgpd", "morocco", "maroc", "algeria", "tunisia", "france", "germany", "09-08", "cndp"):
        assert word not in blob, word
