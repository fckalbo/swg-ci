"""W6F: alerts say the right thing (Lab A LABA-01, LABA-08, LABA-17).

- LABA-01 (S52 → S41 17:37:55Z): a chat "Cleared: Proxy (Envoy) just restarted" was posted for an
  occurrence whose opening post was never sent (held by the 15-min re-open cooldown).
- LABA-08 (S53): a failing chat channel was reported in the bell as "Notification emails are failing".
- LABA-17 (every listener post): chat alerts reached Apprise with type "info", even critical ones.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest

from sidecar.app import database as database_mod
from sidecar.app.notifications import dispatch, inbox, preferences
from sidecar.tests.test_n25c_r2_notify_dispatch_redis_down import (  # noqa: F401
    NOW,
    FakeDB,
    FakeMongoAnchor,
    _seed_lag_row,
)
from sidecar.tests.test_notify_dispatch import T0, item

# --- LABA-01: no "Cleared" for an opening post that was never sent ----------------------------------


def _send(posts: list[dict], st: dict, now) -> None:
    for p in posts:
        dispatch.apply_mark(st, p["mark"], now)


def test_no_cleared_post_for_an_occurrence_held_by_the_cooldown() -> None:
    """S52/S41: EnvoyRestarted #1 posted and cleared; #2 opened 6 min after #1's post (held by the
    15-min cooldown) and resolved before the cooldown ended: nothing may be posted for #2."""
    st: dict[str, Any] = {"created_at": T0 - timedelta(days=1)}
    first = item("am:envoy", name="EnvoyRestarted", sev="warning")
    posts, st = dispatch.chat_plan(st, [first], T0)
    assert [p["idempotency_key"] for p in posts] == ["chat:am:envoy:1"]
    _send(posts, st, T0)

    cleared_1 = item("am:envoy", name="EnvoyRestarted", sev="warning", state="resolved",
                     resolved_at=T0 + timedelta(minutes=3))
    posts, st = dispatch.chat_plan(st, [cleared_1], T0 + timedelta(minutes=3))
    assert [p["idempotency_key"] for p in posts] == ["chat-resolved:am:envoy:1"]
    _send(posts, st, T0 + timedelta(minutes=3))

    second = item("am:envoy", name="EnvoyRestarted", sev="warning", count=2, opened=T0 + timedelta(minutes=6))
    posts, st = dispatch.chat_plan(st, [second], T0 + timedelta(minutes=6))
    assert posts == []  # held by the cooldown

    cleared_2 = item("am:envoy", name="EnvoyRestarted", sev="warning", count=2, state="resolved",
                     opened=T0 + timedelta(minutes=6), resolved_at=T0 + timedelta(minutes=9))
    for minutes in (9, 10, 20, 40):
        posts, st = dispatch.chat_plan(st, [cleared_2], T0 + timedelta(minutes=minutes))
        assert posts == [], [p["title"] for p in posts]


def test_cleared_is_still_posted_when_the_held_occurrence_was_announced_later() -> None:
    st: dict[str, Any] = {"created_at": T0 - timedelta(days=1)}
    posts, st = dispatch.chat_plan(st, [item("k", name="EnvoyRestarted", sev="warning")], T0)
    _send(posts, st, T0)
    second = item("k", name="EnvoyRestarted", sev="warning", count=2, opened=T0 + timedelta(minutes=6))
    posts, st = dispatch.chat_plan(st, [second], T0 + timedelta(minutes=6))
    assert posts == []
    posts, st = dispatch.chat_plan(st, [second], T0 + timedelta(minutes=16))  # still open after the cooldown
    assert [p["idempotency_key"] for p in posts] == ["chat:k:2"]
    _send(posts, st, T0 + timedelta(minutes=16))
    cleared = item("k", name="EnvoyRestarted", sev="warning", count=2, state="resolved",
                   opened=T0 + timedelta(minutes=6), resolved_at=T0 + timedelta(minutes=20))
    posts, _ = dispatch.chat_plan(st, [cleared], T0 + timedelta(minutes=20))
    assert [p["idempotency_key"] for p in posts] == ["chat-resolved:k:2"]


# --- LABA-17: chat alerts carry their severity to Apprise -------------------------------------------


def test_chat_posts_carry_severity_and_state() -> None:
    st: dict[str, Any] = {"created_at": T0 - timedelta(days=1)}
    crit = item("c", name="EnvoyDown", sev="critical")
    warn = item("w", name="EdgePolicyChangeLag", sev="warning")
    posts, st = dispatch.chat_plan(st, [crit, warn], T0)
    by_key = {p["mark"][1]: p for p in posts}
    assert by_key["c"]["severity"] == "critical" and by_key["c"]["state"] == "open"
    assert by_key["w"]["severity"] == "warning" and by_key["w"]["state"] == "open"
    _send(posts, st, T0)
    cleared = item("c", name="EnvoyDown", sev="critical", state="resolved", resolved_at=T0 + timedelta(minutes=2))
    posts, _ = dispatch.chat_plan(st, [cleared], T0 + timedelta(minutes=2))
    assert posts[0]["state"] == "cleared" and posts[0]["severity"] == "critical"


class _FakeApprise:
    calls: list[dict[str, Any]] = []

    def __init__(self) -> None:
        self.urls: list[str] = []

    def add(self, url: str) -> bool:
        self.urls.append(url)
        return True

    def notify(self, body: str = "", title: str = "", notify_type: str = "info", **_kw: Any) -> bool:
        _FakeApprise.calls.append({"title": title, "body": body, "notify_type": notify_type})
        return True


@pytest.fixture
def fake_apprise(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    apprise = pytest.importorskip("apprise")
    from sidecar.app.mail_engine import chat, outbound

    _FakeApprise.calls = []
    monkeypatch.setattr(apprise, "Apprise", _FakeApprise)

    async def _urls() -> list[str]:
        return ["slack://T0LABA17/B0LABA17/fixturefixturefixture0000"]

    monkeypatch.setattr(chat, "load", _urls)
    monkeypatch.setattr(outbound, "_coll", lambda: None)
    return _FakeApprise.calls


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "severity,state,expected",
    [
        ("critical", "open", "failure"),
        ("warning", "open", "warning"),
        ("info", "open", "info"),
        ("critical", "cleared", "success"),
        (None, None, "info"),  # the console's "Send test message"
        ("bogus", "open", "info"),
    ],
)
async def test_chat_notify_maps_severity_to_the_apprise_type(fake_apprise, severity, state, expected) -> None:
    from sidecar.app.mail_engine import chat

    kwargs: dict[str, Any] = {}
    if severity is not None:
        kwargs["severity"] = severity
    if state is not None:
        kwargs["state"] = state
    out = await chat.notify(title="[Amastan · System] Proxy (Envoy) restarted or is down", body="b", **kwargs)
    assert out["status"] == "sent"
    assert fake_apprise[-1]["notify_type"] == expected


@pytest.mark.asyncio
async def test_mail_engine_notify_route_passes_severity_and_state(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.mail_engine import chat, service

    seen: dict[str, Any] = {}

    async def _notify(**kw: Any) -> dict[str, Any]:
        seen.update(kw)
        return {"status": "sent"}

    monkeypatch.setattr(chat, "notify", _notify)
    await service.chat_notify(body={"title": "t", "body": "b", "idempotency_key": "k", "severity": "critical", "state": "open"})
    assert seen["severity"] == "critical" and seen["state"] == "open"


# --- LABA-08: a failing chat channel is not "Notification emails are failing" -----------------------


@pytest.fixture
def fake_db(monkeypatch: pytest.MonkeyPatch) -> FakeDB:
    db = FakeDB()
    db.set_server_now(NOW)
    monkeypatch.setattr(database_mod, "mongo_collection", FakeMongoAnchor(db))
    return db


def _channels(monkeypatch: pytest.MonkeyPatch, *, mail_ok: bool, chat_ok: bool, snmp_ok: bool | None) -> list[dict]:
    sends: list[dict] = []

    async def send(**payload: Any) -> dict[str, Any]:
        sends.append({"channel": "mail", **payload})
        return {"status": "sent"} if mail_ok else {"status": "failed", "reason": "auth_failed"}

    async def call(method: str, path: str, **kwargs: Any) -> Any:
        body = kwargs.get("json") or {}
        if method == "GET" and path == "/v1/chat":
            return {"channels": [{"index": 0, "label": "json://192.168.122.…/••••"}]}
        if method == "POST" and path == "/v1/notify":
            sends.append({"channel": "chat", **body})
            return {"status": "sent"} if chat_ok else {"status": "failed", "reason": "channel_refused"}
        if method == "GET" and path == "/v1/snmp":
            return {"enabled": snmp_ok is not None}
        if method == "POST" and path == "/v1/snmp/trap":
            sends.append({"channel": "snmp", **body})
            return {"status": "sent"} if snmp_ok else {"status": "failed", "reason": "unreachable"}
        raise AssertionError(f"unexpected mail_client.call {method} {path}")

    monkeypatch.setattr("sidecar.app.mail.client.send", send)
    monkeypatch.setattr("sidecar.app.mail.client.call", call)
    monkeypatch.setattr("sidecar.app.mail.client.enabled", lambda: True)
    return sends


def _row(db: FakeDB, key: str) -> dict | None:
    return db["notifications_inbox"].docs.get(key)


def _is_open(db: FakeDB, key: str) -> bool:
    row = _row(db, key)
    return bool(row) and row.get("state") == inbox.OPEN


@pytest.mark.asyncio
async def test_failing_chat_channel_is_reported_as_chat_not_email(fake_db: FakeDB, monkeypatch) -> None:
    """S53: listener refused / 503 → the bell said "Notification emails are failing"."""
    _seed_lag_row(fake_db)
    sends = _channels(monkeypatch, mail_ok=True, chat_ok=False, snmp_ok=None)
    out = await dispatch.dispatch_tick("holder-a", now=NOW)
    assert out is not None and out["failed"] >= 1
    assert any(s["channel"] == "mail" for s in sends)  # the email did go out
    assert not _is_open(fake_db, "sidecar:alert.delivery_failing")
    row = _row(fake_db, "sidecar:alert.chat_failing")
    assert row is not None and row["state"] == inbox.OPEN
    assert "chat" in row["title"].lower() and "email" not in row["title"].lower()
    assert "chat post" in row["summary"]
    assert preferences.category_for("alert.chat_failing", "critical") == "system"

    # The channel comes back: the chat row clears, nothing is said about email.
    sends2 = _channels(monkeypatch, mail_ok=True, chat_ok=True, snmp_ok=None)
    await dispatch.dispatch_tick("holder-a", now=NOW + timedelta(seconds=30))
    assert any(s["channel"] == "chat" for s in sends2)
    assert _row(fake_db, "sidecar:alert.chat_failing")["state"] == inbox.RESOLVED
    assert not _is_open(fake_db, "sidecar:alert.delivery_failing")


@pytest.mark.asyncio
async def test_failing_email_is_still_reported_as_email(fake_db: FakeDB, monkeypatch) -> None:
    _seed_lag_row(fake_db)
    _channels(monkeypatch, mail_ok=False, chat_ok=True, snmp_ok=None)
    await dispatch.dispatch_tick("holder-a", now=NOW)
    row = _row(fake_db, "sidecar:alert.delivery_failing")
    assert row is not None and row["state"] == inbox.OPEN
    assert "email" in row["title"].lower()
    assert not _is_open(fake_db, "sidecar:alert.chat_failing")


@pytest.mark.asyncio
async def test_failing_snmp_receiver_is_reported_as_snmp(fake_db: FakeDB, monkeypatch) -> None:
    _seed_lag_row(fake_db)
    _channels(monkeypatch, mail_ok=True, chat_ok=True, snmp_ok=False)
    await dispatch.dispatch_tick("holder-a", now=NOW)
    row = _row(fake_db, "sidecar:alert.snmp_failing")
    assert row is not None and row["state"] == inbox.OPEN
    assert "snmp" in row["title"].lower() and "email" not in row["title"].lower()
    assert not _is_open(fake_db, "sidecar:alert.delivery_failing")
    assert not _is_open(fake_db, "sidecar:alert.chat_failing")
    assert preferences.category_for("alert.snmp_failing", "critical") == "system"


@pytest.mark.asyncio
async def test_chat_post_body_carries_the_severity_to_the_mail_engine(fake_db: FakeDB, monkeypatch) -> None:
    _seed_lag_row(fake_db)
    sends = _channels(monkeypatch, mail_ok=True, chat_ok=True, snmp_ok=None)
    await dispatch.dispatch_tick("holder-a", now=NOW)
    chat = [s for s in sends if s["channel"] == "chat"]
    assert chat and chat[0]["severity"] == "warning" and chat[0]["state"] == "open"
