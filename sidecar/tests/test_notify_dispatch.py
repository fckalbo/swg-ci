"""ME-3: notification router + digests (pure planner)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

from sidecar.app.notifications import dispatch as d
from sidecar.app.notifications import preferences as p

UTC_TZ = ZoneInfo("UTC")
T0 = datetime(2026, 11, 2, 10, 0, tzinfo=UTC)  # Monday 10:00


def prefs(**cats):
    raw = {"email": "it@customer.test", "categories": {k: {"frequency": v} for k, v in cats.items()}}
    return p.normalize(raw)


def item(i, name="HostDiskSpaceCritical", sev="critical", state="open", count=1, opened=T0, **kw):
    return {"id": i, "name": name, "severity": sev, "state": state, "count": count, "title": f"T{i}",
            "opened_at": opened, "category": p.category_for(name, sev), **kw}


def state(created=T0 - timedelta(days=1), **kw):
    return {"created_at": created, **kw}


def run(pr, st, items, now=T0):
    return d.plan("u1", pr, st, items, now, UTC_TZ)


def send_all(mails, st, now=T0):
    for m in mails:
        d.apply_mark(st, m["mark"], now)


def test_system_problem_mailed_once_per_occurrence():
    pr, st = prefs(), state()
    mails, st = run(pr, st, [item("a")])
    assert len(mails) == 1 and mails[0]["subject"].startswith("[Amastan · System]")
    send_all(mails, st)
    again, st = run(pr, st, [item("a")], T0 + timedelta(minutes=1))
    assert again == []
    # re-opened 20 min later = new occurrence = new mail
    reopened, _ = run(pr, st, [item("a", count=2, opened=T0 + timedelta(minutes=20))], T0 + timedelta(minutes=20))
    assert len(reopened) == 1 and reopened[0]["idempotency_key"] == "imm:u1:a:2"


def test_not_marked_when_send_failed_so_retried():
    pr, st = prefs(), state()
    mails, st = run(pr, st, [item("a")])
    # no apply_mark (engine refused)
    again, _ = run(pr, st, [item("a")], T0 + timedelta(minutes=1))
    assert len(again) == 1 and again[0]["idempotency_key"] == mails[0]["idempotency_key"]


def test_flapping_waits_for_cooldown():
    pr, st = prefs(), state()
    mails, st = run(pr, st, [item("a")])
    send_all(mails, st)
    flap, _ = run(pr, st, [item("a", count=2, opened=T0 + timedelta(minutes=5))], T0 + timedelta(minutes=5))
    assert flap == []


def test_old_problems_are_baseline_not_flood():
    pr, st = prefs(), state(created=T0)
    mails, st = run(pr, st, [item("old", opened=T0 - timedelta(hours=3))])
    assert mails == [] and st["imm"]["old"] == 1


def test_quiet_hours_delay_security_but_never_system():
    pr = prefs()
    pr["quiet_hours"] = {"enabled": True, "start": "09:00", "end": "11:00"}
    items = [item("sys"), item("sec", name="SomePhishSpike", sev="warning")]
    mails, _ = run(pr, state(), items)
    assert [m["mark"][1] for m in mails] == ["sys"]


def test_device_daily_not_immediate():
    pr = prefs(devices="daily")
    mails, _ = run(pr, state(), [item("pc", name="endpoint.unreachable", sev="warning")])
    assert mails == []


def test_off_category_never_mailed_but_system_cannot_be_off():
    pr = prefs(security="off", system="off")
    mails, _ = run(pr, state(), [item("sec", name="X", sev="warning"), item("sys")])
    assert [m["mark"][1] for m in mails] == ["sys"]


def test_daily_digest_lists_open_and_cleared_and_skips_empty():
    pr = prefs(devices="daily")  # daily at 08:00
    st = state(slot={"daily": (T0 - timedelta(days=1, hours=2)).isoformat()})  # yesterday 08:00
    items = [
        item("pc1", name="endpoint.unreachable", sev="warning"),
        item("pc2", name="endpoint.unreachable", sev="warning", state="resolved", resolved_at=T0 - timedelta(hours=5)),
    ]
    mails, st = run(pr, st, items)
    dig = [m for m in mails if m["kind"] == "digest_daily"]
    assert len(dig) == 1 and "1 open, 1 cleared" in dig[0]["subject"]
    send_all(dig, st)
    again, _ = run(pr, st, items, T0 + timedelta(hours=1))
    assert not [m for m in again if m["kind"] == "digest_daily"]
    # next day, nothing open or cleared -> no mail, slot still advances
    nxt, st2 = run(pr, st, [], T0 + timedelta(days=1))
    assert nxt == [] and st2["slot"]["daily"].startswith("2026-11-03T08:00")


def test_first_run_sets_digest_baseline_without_sending():
    pr = prefs(devices="hourly")
    mails, st = run(pr, {}, [item("pc", name="endpoint.unreachable", sev="warning")])
    assert mails == [] and "hourly" in st["slot"]


def test_weekly_slot_is_last_chosen_weekday():
    pr = prefs(reports="weekly")
    pr["weekly_day"], pr["daily_time"] = "fri", "07:30"
    slot = d.current_slot("weekly", pr, T0, UTC_TZ)
    assert slot == datetime(2026, 10, 30, 7, 30, tzinfo=UTC)


def test_rate_limit_then_one_summary_mail():
    pr, st = prefs(), state()
    items = [item(f"i{n}") for n in range(d.MAX_IMMEDIATE_PER_HOUR + 5)]
    mails, st = run(pr, st, items)
    imm = [m for m in mails if m["mark"][0] == "imm"]
    flood = [m for m in mails if m["mark"][0] == "flood"]
    assert len(imm) == d.MAX_IMMEDIATE_PER_HOUR and len(flood) == 1 and "5 more" in flood[0]["subject"]


def test_no_email_address_no_mail():
    pr = prefs()
    pr["email"] = ""
    mails, _ = run(pr, state(), [item("a")])
    assert mails == []


def test_quiet_hours_over_midnight():
    pr = prefs()
    pr["quiet_hours"] = {"enabled": True, "start": "22:00", "end": "06:00"}
    assert d.in_quiet_hours(pr, datetime(2026, 11, 2, 23, 30, tzinfo=UTC), UTC_TZ)
    assert d.in_quiet_hours(pr, datetime(2026, 11, 2, 5, 0, tzinfo=UTC), UTC_TZ)
    assert not d.in_quiet_hours(pr, datetime(2026, 11, 2, 12, 0, tzinfo=UTC), UTC_TZ)


def test_french_mails_for_french_recipient():
    pr = prefs()
    pr["lang"] = "fr"
    mails, _ = run(pr, state(), [item("a")])
    assert mails[0]["subject"].startswith("[Amastan · Système]")
    assert "Gravité" in mails[0]["text"]


def test_rate_limit_summary_mail_in_english_by_default():
    pr, st = prefs(), state()
    items = [item(f"i{n}") for n in range(d.MAX_IMMEDIATE_PER_HOUR + 1)]
    mails, _ = run(pr, st, items)
    assert any("Many alerts" in m["subject"] for m in mails)


def test_shared_recipient_is_planned_like_an_admin():
    pr = p.normalize({"email": "it-alerts@customer.test", "categories": {"system": {"frequency": "off"}}})
    mails, _ = d.plan("shared:it-alerts@customer.test", pr, state(), [item("a")], T0, UTC_TZ)
    assert mails and mails[0]["to"] == ["it-alerts@customer.test"]
    assert mails[0]["idempotency_key"].startswith("imm:shared:it-alerts@customer.test:")


def test_chat_posts_system_and_security_once_per_occurrence():
    items = [item("sys"), item("sec", name="PhishSpike", sev="warning"), item("pc", name="endpoint.unreachable", sev="warning")]
    posts, st = d.chat_plan({"created_at": T0 - timedelta(days=1)}, items, T0)
    assert sorted(p_["mark"][1] for p_ in posts) == ["sec", "sys"]
    for p_ in posts:
        d.apply_mark(st, p_["mark"], T0)
    again, _ = d.chat_plan(st, items, T0 + timedelta(minutes=1))
    assert again == []


def test_chat_first_run_is_a_baseline():
    posts, st = d.chat_plan(None, [item("old", opened=T0 - timedelta(hours=1))], T0)
    assert posts == [] and st["imm"]["old"] == 1


def test_chat_recent_open_not_baselined_on_first_run():
    """Problems opened within CHAT_BASELINE_AGE of the first tick must still notify
    (attempt-24: first __chat__ created_at lands after first_seen)."""
    opened = T0 - timedelta(seconds=13)
    posts, st = d.chat_plan(None, [item("lag", opened=opened)], T0)
    assert len(posts) == 1 and posts[0]["idempotency_key"] == "chat:lag:1"
    d.apply_mark(st, posts[0]["mark"], T0)
    cleared_item = item("lag", opened=opened, state="resolved", resolved_at=T0 + timedelta(minutes=1))
    resolved, st2 = d.chat_plan(st, [cleared_item], T0 + timedelta(minutes=1))
    assert len(resolved) == 1 and resolved[0]["idempotency_key"] == "chat-resolved:lag:1"
    d.apply_mark(st2, resolved[0]["mark"], T0 + timedelta(minutes=1))
    again, _ = d.chat_plan(st2, [cleared_item], T0 + timedelta(minutes=2))
    assert again == []
