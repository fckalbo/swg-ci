"""W11 slice 4 round 2a, part 1: API times are ISO-8601 UTC (shapes contract ``w11-backend-shapes-w8-frames.md`` §c).

Storage stays unix ms. Out: ``expires_at``, ``created_at`` and ``updated_at`` are ``YYYY-MM-DDTHH:MM:SS.mmmZ`` or
null, in every route answer and in the trail rows. In: ``expires_at`` is ISO-8601 with ``Z`` or an explicit
offset, or null. A naive time, an unparseable string or a number is 422 ``{"code": "invalid_time", "message"}``.
Digits past the millisecond are truncated. The past and 90-day checks run on the converted value.
"""

from __future__ import annotations

import pytest

from sidecar.tests.identity_rules_env import (  # noqa: F401 - api is a fixture
    BASE,
    DAY_MS,
    ISO_RE,
    api,
    body,
    host,
    iso,
    iso_offset,
    now_ms,
    stored_row,
)

TIME_FIELDS = ("expires_at", "created_at", "updated_at")


def _create(api, **kw):
    return api.client.post(BASE, json=body(**kw))


def _detail(r) -> dict:
    d = r.json().get("detail")
    return d if isinstance(d, dict) else {"raw": d}


def _shape(rule: dict, *, expiry: bool) -> None:
    for f in ("created_at", "updated_at"):
        assert isinstance(rule[f], str) and ISO_RE.fullmatch(rule[f]), (f, rule[f])
    if expiry:
        assert isinstance(rule["expires_at"], str) and ISO_RE.fullmatch(rule["expires_at"]), rule["expires_at"]
    else:
        assert rule["expires_at"] is None


# --- out ----------------------------------------------------------------------------------------------


def test_every_answer_writes_the_three_times_in_iso_utc(api) -> None:
    exp = now_ms() + 5 * DAY_MS
    created = _create(api, expires_at=iso(exp))
    assert created.status_code == 201, created.text
    rule = created.json()["rule"]
    _shape(rule, expiry=True)
    assert rule["expires_at"] == iso(exp)
    doc = api.mongo.rules.docs[rule["id"]]
    assert all(isinstance(doc[f], int) and not isinstance(doc[f], bool) for f in TIME_FIELDS)  # storage: ms
    assert rule["created_at"] == iso(doc["created_at"]) and rule["updated_at"] == iso(doc["updated_at"])

    listed = api.client.get(BASE).json()["rules"][0]
    one = api.client.get(f"{BASE}/{rule['id']}").json()["rule"]
    for answer in (listed, one):
        _shape(answer, expiry=True)
        assert {f: answer[f] for f in TIME_FIELDS} == {f: rule[f] for f in TIME_FIELDS}

    patched = api.client.patch(f"{BASE}/{rule['id']}", json={"rev": 1, "expires_at": None})
    assert patched.status_code == 200, patched.text
    _shape(patched.json()["rule"], expiry=False)
    assert api.mongo.rules.docs[rule["id"]]["expires_at"] is None


def test_no_end_is_null(api) -> None:
    rule = _create(api).json()["rule"]
    _shape(rule, expiry=False)


def test_a_stored_time_that_cannot_be_read_is_null_and_the_row_is_flagged(api) -> None:
    doc = stored_row(1, expires_at="2027-01-01T00:00:00Z", created_at="yesterday", updated_at=None)
    api.mongo.rules.docs[doc["_id"]] = doc
    rule = api.client.get(f"{BASE}/{doc['_id']}").json()["rule"]
    assert (rule["expires_at"], rule["created_at"], rule["updated_at"]) == (None, None, None)
    assert "bad_expiry" in rule["malformed"]


def test_stored_ms_map_to_iso_losslessly(api) -> None:
    for i, ms in enumerate((0, 1, 999, 1_000, 1_835_438_400_123, 253_402_300_799_999)):
        doc = stored_row(i + 1, created_at=ms, updated_at=ms, target=host(f"t{i}.example"))
        api.mongo.rules.docs[doc["_id"]] = doc
    got = {r["id"]: r["created_at"] for r in api.client.get(BASE).json()["rules"]}
    assert list(got.values()) == [
        "1970-01-01T00:00:00.000Z",
        "1970-01-01T00:00:00.001Z",
        "1970-01-01T00:00:00.999Z",
        "1970-01-01T00:00:01.000Z",
        "2028-02-29T12:00:00.123Z",
        "9999-12-31T23:59:59.999Z",
    ]


# --- in -----------------------------------------------------------------------------------------------


def _future(days: int = 7) -> int:
    return now_ms() + days * DAY_MS


@pytest.mark.parametrize(
    "value",
    [
        "2027-01-01T00:00:00",  # naive: no zone, ambiguous
        "2027-01-01",  # a date alone is naive too
        "2027-01-01 00:00:00Z",  # a space for T
        "2027-01-01T00:00:00+0530",  # an offset without the colon
        " 2027-01-01T00:00:00Z",
        "2027-02-30T00:00:00Z",
        "2027-01-01T24:00:00Z",
        "2027-01-01T00:00:00+24:00",
        "tomorrow",
        "",
        "1767225600000",
        1767225600000,  # a client still sending ms
        0,
        1.5,
        True,
        {"at": "2027-01-01T00:00:00Z"},
        ["2027-01-01T00:00:00Z"],
    ],
)
def test_an_expiry_that_is_not_iso_with_a_zone_is_422_invalid_time(api, value) -> None:
    r = _create(api, expires_at=value)
    assert r.status_code == 422, r.text
    d = _detail(r)
    assert set(d) == {"code", "message"} and d["code"] == "invalid_time", d
    assert api.mongo.rules.docs == {} and api.trail.rows == [] and api.mongo.rev() == 0


@pytest.mark.parametrize("value", ["2027-01-01T00:00:00", 1767225600000, "soon"])
def test_patch_refuses_the_same_times(api, value) -> None:
    rule = _create(api).json()["rule"]
    r = api.client.patch(f"{BASE}/{rule['id']}", json={"rev": 1, "expires_at": value})
    assert r.status_code == 422 and _detail(r)["code"] == "invalid_time", r.text
    assert api.mongo.rules.docs[rule["id"]]["expires_at"] is None
    assert api.trail.states("identity_rule.update") == []


@pytest.mark.parametrize("hours,minutes", [(5, 30), (-8, 0), (0, 0)])
def test_an_offset_is_converted_to_utc_and_comes_back_as_the_same_instant(api, hours: int, minutes: int) -> None:
    ms = _future()
    sent = iso_offset(ms, hours, minutes)
    r = _create(api, expires_at=sent)
    assert r.status_code == 201, r.text
    rule = r.json()["rule"]
    assert api.mongo.rules.docs[rule["id"]]["expires_at"] == ms
    assert rule["expires_at"] == iso(ms)
    assert api.client.get(f"{BASE}/{rule['id']}").json()["rule"]["expires_at"] == iso(ms)


def test_lowercase_z_is_accepted(api) -> None:
    ms = _future()
    r = _create(api, expires_at=iso(ms)[:-1] + "z")
    assert r.status_code == 201 and r.json()["rule"]["expires_at"] == iso(ms)


def test_digits_past_the_millisecond_are_truncated(api) -> None:
    ms = _future() // 1000 * 1000 + 123
    sent = iso(ms)[:-1] + "999Z"  # ...00.123999Z
    r = _create(api, expires_at=sent)
    assert r.status_code == 201, r.text
    assert api.mongo.rules.docs[r.json()["rule"]["id"]]["expires_at"] == ms
    assert r.json()["rule"]["expires_at"] == iso(ms)


@pytest.mark.parametrize(
    "offset_ms,reason",
    [(-60_000, "past"), (90 * DAY_MS + 3_600_000, "too_far")],
)
def test_the_window_checks_run_on_the_converted_value(api, offset_ms: int, reason: str) -> None:
    # Written in another zone: the check is on the instant, not on the clock reading.
    r = _create(api, expires_at=iso_offset(now_ms() + offset_ms, -8))
    assert r.status_code == 422, r.text
    assert _detail(r)["code"] == "invalid_expiry" and _detail(r)["reason"] == reason


# --- the trail ------------------------------------------------------------------------------------------


def test_the_trail_rows_write_times_in_iso(api) -> None:
    first, second = _future(3), _future(10)
    rule = _create(api, expires_at=iso(first)).json()["rule"]
    api.client.patch(f"{BASE}/{rule['id']}", json={"rev": 1, "expires_at": iso(second)})
    api.client.patch(f"{BASE}/{rule['id']}", json={"rev": 2, "expires_at": None})
    api.client.delete(f"{BASE}/{rule['id']}")
    rows = [(r["action"], r["details"]) for r in api.trail.rows]
    create = [d for a, d in rows if a == "identity_rule.create"]
    updates = [d for a, d in rows if a == "identity_rule.update"]
    delete = [d for a, d in rows if a == "identity_rule.delete"]
    assert [d["state"] for d in create] == ["started", "completed"]
    assert all(d["expires_at"] == iso(first) for d in create)
    assert [d["state"] for d in updates] == ["started", "completed", "started", "completed"]
    assert updates[0]["changed"]["expires_at"] == {"from": iso(first), "to": iso(second)}
    assert updates[0]["expires_at"] == iso(second) and updates[1]["expires_at"] == iso(second)
    assert updates[2]["changed"]["expires_at"] == {"from": iso(second), "to": None}
    assert updates[2]["expires_at"] is None
    assert [d["state"] for d in delete] == ["started", "completed"] and delete[0]["expires_at"] is None
    # No time in any trail row is a number.
    for _a, d in rows:
        times = [d.get("expires_at")] + [c[k] for f, c in d.get("changed", {}).items() if f == "expires_at" for k in c]
        assert all(t is None or (isinstance(t, str) and ISO_RE.fullmatch(t)) for t in times), d
