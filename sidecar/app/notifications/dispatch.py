"""Notification router + digests (ME-3, founder pack doc 21 §3): inbox × each admin's preferences → mail.

Runs every NOTIFY_DISPATCH_SECONDS while the mail engine is enabled. A MongoDB lease elects a
single dispatcher across sidecars/workers (independent of the Redis background leader) so
mail/chat/SNMP keep flowing during a Redis outage without double-sends.
`plan()` is pure (prefs, state, items, now → mails + new state) so every rule is unit-tested:
- System is always immediate and ignores quiet hours (also enforced in preferences.normalize).
- One immediate mail per problem occurrence (inbox `count`); a problem that re-opens within
  15 min of the last mail waits; max 30 immediate mails per hour per person, then one summary.
- Digests (hourly / daily / weekly) list open items + what cleared since the last digest;
  empty digests are not sent. First run only sets the baseline (no flood of old problems).
- A mail is marked sent only after the engine accepts it; the engine's idempotency_key makes
  a sidecar restart between "accepted" and "state saved" harmless.
"""

from __future__ import annotations

import asyncio
import logging
import os
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

from .. import database
from . import inbox, preferences

logger = logging.getLogger(__name__)

_STATE = "notification_dispatch"
_LEASE_COLL = "notification_dispatch_lease"
_LEASE_ID = "notify_dispatch"
# Longest single outbound call: mail_client.send → POST /v1/send (mail/client.py timeout=90s).
# Chat notify is 40s and SNMP trap 20s; each send renews the lease first, so TTL must only
# outlive one call (plus renew), not the whole tick. Dead-holder takeover bound = this TTL.
LONGEST_SINGLE_SEND_SECONDS = 90
LEASE_TTL_SECONDS = 150  # strictly > LONGEST_SINGLE_SEND_SECONDS
REOPEN_COOLDOWN = timedelta(minutes=15)
MAX_IMMEDIATE_PER_HOUR = 30
_DAYS = preferences.WEEKDAYS
_LABEL = {
    "en": {"system": "System", "security": "Security", "licence": "Licence & capacity", "identity": "Identity & access",
           "devices": "Devices", "reports": "Reports", "rules": "Rules"},
    "fr": {"system": "Système", "security": "Sécurité", "licence": "Licence et capacité", "identity": "Identité et accès",
           "devices": "Appareils", "reports": "Rapports", "rules": "Règles"},
}
# Frame text of the mails. Problem titles / what-to-do come from inbox GUIDANCE (English for now).
_TXT = {
    "en": {"todo": "What to do:", "severity": "Severity", "console_url": "Open the console: {url}/notifications",
           "console": "Open the Amastan console: System › Alerts.", "alert": "Alert",
           "word": {"hourly": "Hourly", "daily": "Daily", "weekly": "Weekly"},
           "dsubj": "[Amastan] {word} summary: {open} open, {cleared} cleared",
           "dintro": "{word} summary from your Amastan appliance.", "still": "Still open ({n}):",
           "cleared": "Cleared since the last summary ({n}):",
           "fsubj": "[Amastan] Many alerts — {n} more not emailed this hour",
           "fbody": "Your appliance raised more alerts than the hourly email limit."},
    "fr": {"todo": "Que faire :", "severity": "Gravité", "console_url": "Ouvrir la console : {url}/notifications",
           "console": "Ouvrez la console Amastan : Système › Alertes.", "alert": "Alerte",
           "word": {"hourly": "Horaire", "daily": "Quotidien", "weekly": "Hebdomadaire"},
           "dsubj": "[Amastan] Résumé {word}: {open} ouvert(s), {cleared} résolu(s)",
           "dintro": "Résumé {word} de votre appliance Amastan.", "still": "Toujours ouverts ({n}) :",
           "cleared": "Résolus depuis le dernier résumé ({n}) :",
           "fsubj": "[Amastan] Nombreuses alertes — {n} de plus non envoyées cette heure",
           "fbody": "Votre appliance a levé plus d’alertes que la limite d’e-mails par heure."},
}


def _t(lang: str) -> dict[str, Any]:
    return _TXT.get(lang, _TXT["en"])


def _lab(lang: str, cat: str | None) -> str:
    return _LABEL.get(lang, _LABEL["en"]).get(cat or "", "")


def _tz() -> ZoneInfo:
    try:
        return ZoneInfo(os.getenv("NOTIFY_TZ") or os.getenv("TZ") or "UTC")
    except Exception:
        return ZoneInfo("UTC")


def _hhmm(v: str) -> tuple[int, int]:
    h, m = v.split(":")
    return int(h), int(m)


def current_slot(freq: str, prefs: dict[str, Any], now: datetime, tz: ZoneInfo) -> datetime:
    """Start of the digest period that `now` is in (UTC). A digest is due when this moves forward."""
    local = now.astimezone(tz)
    if freq == "hourly":
        return local.replace(minute=0, second=0, microsecond=0).astimezone(UTC)
    h, m = _hhmm(prefs.get("daily_time") or "08:00")
    at = local.replace(hour=h, minute=m, second=0, microsecond=0)
    if freq == "daily":
        return (at if local >= at else at - timedelta(days=1)).astimezone(UTC)
    want = _DAYS.index(prefs.get("weekly_day") or "mon")
    at -= timedelta(days=(local.weekday() - want) % 7)
    if at > local:
        at -= timedelta(days=7)
    return at.astimezone(UTC)


def in_quiet_hours(prefs: dict[str, Any], now: datetime, tz: ZoneInfo) -> bool:
    q = prefs.get("quiet_hours") or {}
    if not q.get("enabled"):
        return False
    t = now.astimezone(tz).time()
    (sh, sm), (eh, em) = _hhmm(q["start"]), _hhmm(q["end"])
    start, end = t.replace(hour=sh, minute=sm), t.replace(hour=eh, minute=em)
    t = t.replace(second=0, microsecond=0)
    return start <= t < end if start <= end else (t >= start or t < end)


def _as_dt(v: Any) -> datetime | None:
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=UTC)
    if isinstance(v, str) and v:
        try:
            d = datetime.fromisoformat(v)
            return d if d.tzinfo else d.replace(tzinfo=UTC)
        except ValueError:
            return None
    return None


def _immediate_mail(item: dict[str, Any], lang: str = "en") -> tuple[str, str]:
    tx = _t(lang)
    cat = _lab(lang, item.get("category")) or tx["alert"]
    subject = f"[Amastan · {cat}] {item.get('title') or item.get('name')}"
    lines = [item.get("title") or item.get("name") or "", ""]
    if item.get("summary") and item.get("summary") != item.get("title"):
        lines += [item["summary"], ""]
    if item.get("what_to_do"):
        lines += [tx["todo"], item["what_to_do"], ""]
    lines += [f"{tx['severity']}: {item.get('severity', '')}", _console_line(lang)]
    return subject, "\n".join(lines)


def _digest_mail(freq: str, open_items: list[dict], cleared: list[dict], lang: str = "en") -> tuple[str, str]:
    tx = _t(lang)
    word = tx["word"][freq]
    subject = tx["dsubj"].format(word=word, open=len(open_items), cleared=len(cleared))
    lines = [tx["dintro"].format(word=word), ""]
    if open_items:
        lines.append(tx["still"].format(n=len(open_items)))
        for it in open_items:
            lines.append(f"  - [{_lab(lang, it.get('category'))}] {it.get('title')}")
            if it.get("what_to_do"):
                lines.append(f"      {tx['todo']} {it['what_to_do']}")
        lines.append("")
    if cleared:
        lines.append(tx["cleared"].format(n=len(cleared)))
        lines += [f"  - [{_lab(lang, it.get('category'))}] {it.get('title')}" for it in cleared]
        lines.append("")
    lines.append(_console_line(lang))
    return subject, "\n".join(lines)


def _console_line(lang: str = "en") -> str:
    url = (os.getenv("ADMIN_UI_PUBLIC_URL") or "").strip().rstrip("/")
    tx = _t(lang)
    return tx["console_url"].format(url=url) if url else tx["console"]


def plan(
    uid: str, prefs: dict[str, Any], state: dict[str, Any] | None, items: list[dict[str, Any]],
    now: datetime, tz: ZoneInfo,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Decide which mails to send now. Returns (mails, new_state). Each mail carries `mark` = the
    state change to apply once the engine accepted it."""
    st = {"imm": {}, "imm_at": {}, "slot": {}, "hour": {}, **(state or {})}
    st.setdefault("created_at", now)
    to = prefs.get("email") or ""
    mails: list[dict[str, Any]] = []
    if not to:
        return mails, st
    cats = prefs["categories"]
    lang = prefs.get("lang") or "en"
    since = _as_dt(st["created_at"]) or now
    quiet = in_quiet_hours(prefs, now, tz)

    # --- immediate ---
    hour_key = now.strftime("%Y%m%d%H")
    sent_this_hour = int(st["hour"].get(hour_key, 0))
    over_limit: list[dict] = []
    for it in items:
        cat = it.get("category") or preferences.category_for(it.get("name", ""), it.get("severity", "warning"))
        it["category"] = cat
        if it.get("state") != inbox.OPEN or cats.get(cat, {}).get("frequency") != "immediate":
            continue
        occ = int(it.get("count") or 1)
        key = it["id"]
        if int(st["imm"].get(key, 0)) >= occ:
            continue
        opened = _as_dt(it.get("opened_at")) or _as_dt(it.get("first_seen")) or now
        if opened < since:
            st["imm"][key] = occ  # existed before this person subscribed: baseline, no mail
            continue
        if quiet and cat != "system":
            continue  # sent when quiet hours end, if still open
        last = _as_dt(st["imm_at"].get(key))
        if last and now - last < REOPEN_COOLDOWN:
            continue  # flapping: wait, then one mail if still open
        if sent_this_hour >= MAX_IMMEDIATE_PER_HOUR:
            over_limit.append(it)
            continue
        subject, text = _immediate_mail(it, lang)
        mails.append({
            "to": [to], "subject": subject, "text": text, "kind": "notification",
            "idempotency_key": f"imm:{uid}:{key}:{occ}",
            "mark": ("imm", key, occ),
        })
        sent_this_hour += 1
    if over_limit:
        flood_key = f"flood:{uid}:{hour_key}"
        if not st.get("flood_sent") == hour_key:
            mails.append({
                "to": [to], "kind": "notification", "idempotency_key": flood_key,
                "subject": _t(lang)["fsubj"].format(n=len(over_limit)),
                "text": _t(lang)["fbody"] + "\n\n"
                + "\n".join(f"  - {i.get('title')}" for i in over_limit[:50]) + "\n\n" + _console_line(lang),
                "mark": ("flood", hour_key, None),
            })

    # --- digests ---
    for freq in ("hourly", "daily", "weekly"):
        wanted = {c for c, v in cats.items() if v.get("frequency") == freq}
        slot = current_slot(freq, prefs, now, tz)
        prev = _as_dt(st["slot"].get(freq))
        if prev is None or not wanted:
            st["slot"][freq] = slot.isoformat()  # baseline, or nothing chosen at this frequency
            continue
        if slot <= prev:
            continue
        open_items = [i for i in items if i.get("category") in wanted and i.get("state") in (inbox.OPEN, inbox.ACKED)]
        cleared = [
            i for i in items
            if i.get("category") in wanted and i.get("state") == inbox.RESOLVED
            and (_as_dt(i.get("resolved_at")) or now) > prev
        ]
        if not open_items and not cleared:
            st["slot"][freq] = slot.isoformat()
            continue
        subject, text = _digest_mail(freq, open_items, cleared, lang)
        mails.append({
            "to": [to], "subject": subject, "text": text, "kind": f"digest_{freq}",
            "idempotency_key": f"dig:{uid}:{freq}:{slot.isoformat()}",
            "mark": ("slot", freq, slot.isoformat()),
        })
    return mails, st


CHAT_CATEGORIES = ("system", "security")
CHAT_STATE_ID = "__chat__"
SNMP_STATE_ID = "__snmp__"
# First chat_plan tick must not flood with long-open problems, but must still notify
# problems that opened in the gap between channel config and the next dispatch tick
# (attempt-24 / DIAG-14: opened < created_at=now baselined EdgePolicyChangeLag forever).
CHAT_BASELINE_AGE = timedelta(hours=1)


def _cleared_chat(item: dict[str, Any], lang: str = "en") -> tuple[str, str]:
    tx = _t(lang)
    cat = _lab(lang, item.get("category")) or tx["alert"]
    title = item.get("title") or item.get("name") or ""
    subject = f"[Amastan · {cat}] Cleared: {title}"
    body = f"Cleared: {title}\n\n{_console_line(lang)}"
    return subject, body


def chat_plan(state: dict[str, Any] | None, items: list[dict[str, Any]], now: datetime) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """ME-6: one chat post (Teams / Slack / webhook) per System or Security problem state change.

    Shared channel, not per person: baseline only problems older than CHAT_BASELINE_AGE on
    first run (no flood of stale opens), 15-min re-open cooldown, and at most one "cleared"
    post per occurrence after an open was announced.
    """
    st = {"imm": {}, "imm_at": {}, "hour": {}, "resolved": {}, **(state or {})}
    st.setdefault("created_at", now)
    st.setdefault("resolved", {})
    since = _as_dt(st["created_at"]) or now
    posts: list[dict[str, Any]] = []
    for it in items:
        cat = it.get("category") or preferences.category_for(it.get("name", ""), it.get("severity", "warning"))
        if cat not in CHAT_CATEGORIES:
            continue
        key, occ = it["id"], int(it.get("count") or 1)
        state_name = it.get("state")
        if state_name == inbox.OPEN:
            if int(st["imm"].get(key, 0)) >= occ:
                continue
            opened = _as_dt(it.get("opened_at")) or _as_dt(it.get("first_seen")) or now
            # Stale opens only: recent opens (within CHAT_BASELINE_AGE of now) still notify
            # even when the first __chat__ created_at lands after first_seen.
            if opened < since and (now - opened) >= CHAT_BASELINE_AGE:
                st["imm"][key] = occ
                continue
            last = _as_dt(st["imm_at"].get(key))
            if last and now - last < REOPEN_COOLDOWN:
                continue
            subject, text = _immediate_mail({**it, "category": cat}, "en")
            posts.append({
                "title": subject, "body": text, "idempotency_key": f"chat:{key}:{occ}",
                "severity": it.get("severity") or "warning", "state": "open",
                "mark": ("imm", key, occ),
            })
        elif state_name == inbox.RESOLVED:
            # Cleared notice only if we announced the open (imm_at set on successful send,
            # not on baseline-only imm marks) — of *this* occurrence (W6F LABA-01: not one an
            # earlier post's cooldown held back).
            if key not in st.get("imm_at", {}) or int(st["imm"].get(key, 0)) < occ:
                continue
            if int(st.get("resolved", {}).get(key, 0)) >= occ:
                continue
            resolved_at = _as_dt(it.get("resolved_at")) or now
            if resolved_at < since and (now - resolved_at) >= CHAT_BASELINE_AGE:
                st.setdefault("resolved", {})[key] = occ
                continue
            subject, text = _cleared_chat({**it, "category": cat}, "en")
            posts.append({
                "title": subject, "body": text, "idempotency_key": f"chat-resolved:{key}:{occ}",
                "severity": it.get("severity") or "warning", "state": "cleared",
                "mark": ("resolved", key, occ),
            })
    return posts, st


def apply_mark(st: dict[str, Any], mark: tuple, now: datetime) -> None:
    kind, a, b = mark
    if kind == "imm":
        st["imm"][a] = b
        st["imm_at"][a] = now.isoformat()
        hk = now.strftime("%Y%m%d%H")
        st["hour"] = {hk: int(st["hour"].get(hk, 0)) + 1}
    elif kind == "resolved":
        st.setdefault("resolved", {})[a] = b
    elif kind == "slot":
        st["slot"][a] = b
    elif kind == "flood":
        st["flood_sent"] = a


class _LeaseLost(Exception):
    """Holder no longer owns the notify-dispatch lease; abort this tick without further sends."""


def _lease_can_take_expr(holder: str, *, now_expr: Any) -> dict[str, Any]:
    """Aggregation predicate: self-renew, or lease missing/null/expired on ``now_expr``.

    Grant when the holder is self, or when ``expires_at`` is missing/null, or when it is
    a BSON date and ``<= now_expr``. Any other ``expires_at`` type (string, number, …)
    is refused so a corrupt foreign lease cannot be overwritten via BSON type order.
    """
    expires_takeable = {
        "$or": [
            {"$eq": [{"$type": "$expires_at"}, "missing"]},
            {"$eq": [{"$type": "$expires_at"}, "null"]},
            {
                "$and": [
                    {"$eq": [{"$type": "$expires_at"}, "date"]},
                    {"$lte": ["$expires_at", now_expr]},
                ]
            },
        ]
    }
    return {
        "$or": [
            {"$eq": ["$holder", holder]},
            expires_takeable,
        ]
    }


def _lease_acquire_pipeline(
    holder: str,
    *,
    now_expr: Any,
    expires_expr: Any,
) -> list[dict[str, Any]]:
    """Single-stage pipeline: write holder/expiry only when ``_lease_can_take_expr``."""
    can = _lease_can_take_expr(holder, now_expr=now_expr)
    return [
        {
            "$set": {
                "holder": {"$cond": [can, holder, "$holder"]},
                "expires_at": {"$cond": [can, expires_expr, "$expires_at"]},
                "renewed_at": {"$cond": [can, now_expr, "$renewed_at"]},
            }
        }
    ]


async def try_hold_dispatch_lease(
    holder: str,
    *,
    now: datetime | None = None,
    ttl_seconds: int | None = None,
) -> bool:
    """Atomically acquire or renew the notify-dispatch Mongo lease for ``holder``.

    Taken only when missing/expired or already held by ``holder``. TTL is bounded
    (``LEASE_TTL_SECONDS``) so a dead process is replaced without waiting on Redis.

    Production (``now is None``) stamps and compares with Mongo ``$$NOW`` inside a
    pipeline ``$cond`` (filter is ``{_id}`` only). MongoDB forbids ``$expr`` in an
    upsert filter (code 224); the fence path may still use ``$expr`` because it is
    upsert=False. Tests may pass ``now=`` to drive a frozen clock without touching
    product defaults.
    """
    if database.mongo_collection is None or not holder:
        return False
    ttl = int(LEASE_TTL_SECONDS if ttl_seconds is None else ttl_seconds)
    if ttl < 1:
        ttl = LEASE_TTL_SECONDS
    coll = database.mongo_collection.database[_LEASE_COLL]
    # Upsert filter must not contain $expr (mongod QueryFeatureNotAllowed / 224).
    filt: dict[str, Any] = {"_id": _LEASE_ID}
    if now is None:
        # Server clock: compare and stamp expiry with $$NOW (milliseconds for $add).
        update: Any = _lease_acquire_pipeline(
            holder,
            now_expr="$$NOW",
            expires_expr={"$add": ["$$NOW", ttl * 1000]},
        )
    else:
        update = _lease_acquire_pipeline(
            holder,
            now_expr=now,
            expires_expr=now + timedelta(seconds=ttl),
        )
    try:
        doc = await coll.find_one_and_update(
            filt,
            update,
            upsert=True,
            return_document=ReturnDocument.AFTER,
        )
    except DuplicateKeyError:
        # Concurrent first insert raced on _id; peer won the empty-collection upsert.
        return False
    return bool(doc) and doc.get("holder") == holder


async def _fence_dispatch_lease(holder: str) -> None:
    """Confirm this holder still owns an unexpired lease (Mongo ``$$NOW``) and extend it.

    Takes no planning ``now``: production always compares and stamps with the Mongo
    server clock. Unlike acquire, an already-expired lease is not reclaimed here — a
    long tick that lagged past TTL must stop so a peer takeover cannot double-send.
    """
    if database.mongo_collection is None or not holder:
        raise _LeaseLost()
    ttl = int(LEASE_TTL_SECONDS)
    if ttl < 1:
        ttl = LEASE_TTL_SECONDS
    coll = database.mongo_collection.database[_LEASE_COLL]
    filt: dict[str, Any] = {
        "_id": _LEASE_ID,
        "holder": holder,
        "$expr": {"$gt": ["$expires_at", "$$NOW"]},
    }
    update: Any = [
        {
            "$set": {
                "holder": holder,
                "expires_at": {"$add": ["$$NOW", ttl * 1000]},
                "renewed_at": "$$NOW",
            }
        }
    ]
    try:
        doc = await coll.find_one_and_update(
            filt,
            update,
            upsert=False,
            return_document=ReturnDocument.AFTER,
        )
    except DuplicateKeyError:
        raise _LeaseLost() from None
    if not doc or doc.get("holder") != holder:
        raise _LeaseLost()


async def dispatch_tick(holder: str, now: datetime | None = None) -> dict[str, int] | None:
    """Acquire/renew the Mongo lease on ``$$NOW``; if held, run one dispatch pass.

    ``now`` is planning-only (prefs/digests inside ``run_once``). Lease acquire never
    takes the planning clock — production always uses Mongo ``$$NOW``.
    """
    if not await try_hold_dispatch_lease(holder):
        return None
    return await run_once(holder, now=now)


# W6F LABA-08: (channel, inbox name, what failed) — one bell row per channel.
_CHANNEL_FAILING = (
    ("mail", "alert.delivery_failing", "notification email(s)"),
    ("chat", "alert.chat_failing", "chat post(s)"),
    ("snmp", "alert.snmp_failing", "SNMP trap(s)"),
)


async def run_once(holder: str, now: datetime | None = None) -> dict[str, int]:
    from ..mail import client as mail_client

    now = now or datetime.now(UTC)
    if database.mongo_collection is None:
        return {"sent": 0, "failed": 0}
    db = database.mongo_collection.database
    rows = await db["notifications_inbox"].find(
        {"$or": [{"state": {"$in": [inbox.OPEN, inbox.ACKED]}},
                 {"state": inbox.RESOLVED, "resolved_at": {"$gte": now - timedelta(days=8)}}]}
    ).to_list(length=2000)
    items = [{**{k: v for k, v in r.items() if k != "_id"}, "id": r["_id"]} for r in rows]
    tz, halt = _tz(), ""
    # W6F LABA-08: counted per channel, so a failing chat channel is not reported as failing email.
    sent_by = {"mail": 0, "chat": 0, "snmp": 0}
    failed_by = {"mail": 0, "chat": 0, "snmp": 0}
    try:
        async for doc in db[preferences._COLLECTION].find({}):
            uid = str(doc["_id"])
            prefs = preferences.normalize(doc)
            state = await db[_STATE].find_one({"_id": uid})
            mails, st = plan(uid, prefs, state, [dict(i) for i in items], now, tz)
            for m in mails:
                mark = m.pop("mark")
                if halt:
                    break  # relay down / not set up: do not hammer it with every pending mail this tick
                await _fence_dispatch_lease(holder)
                try:
                    res = await mail_client.send(**m)
                except Exception as exc:  # engine down / unreachable
                    res = {"status": "failed", "reason": type(exc).__name__}
                if res.get("status") == "sent":
                    apply_mark(st, mark, now)
                    sent_by["mail"] += 1
                    # Persist immediately so a mid-tick takeover cannot resend this occurrence.
                    st.pop("_id", None)
                    await db[_STATE].update_one({"_id": uid}, {"$set": st}, upsert=True)
                elif res.get("reason") == "not_configured":
                    halt = "not_configured"  # mail server not set up yet: nothing is "failing"
                else:
                    failed_by["mail"] += 1
                    logger.warning("notification mail not sent (%s)", res.get("reason"))
                    if res.get("reason") in ("unreachable", "auth_failed", "tls_error", "tls_not_supported") or "Unavailable" in str(res.get("reason")):
                        halt = str(res.get("reason"))
            # Baseline / digest slot updates from plan() (no send).
            st.pop("_id", None)
            await db[_STATE].update_one({"_id": uid}, {"$set": st}, upsert=True)
        # ME-6: chat channels (only when an admin added at least one).
        try:
            channels = (await mail_client.call("GET", "/v1/chat")).get("channels") or []
        except Exception:
            logger.warning("chat channel list unreadable; chat alerts skipped this round", exc_info=True)
            channels = []
        if channels:
            cstate = await db[_STATE].find_one({"_id": CHAT_STATE_ID})
            # W6F-LABA-ALERTS: delivery=direct alerts (MongoDBDown) reach chat from Alertmanager through
            # the mail engine, open and cleared; posting them here too would post them twice.
            posts, cst = chat_plan(cstate, [dict(i) for i in items if (i.get("labels") or {}).get("delivery") != "direct"], now)
            for ptx in posts:
                mark = ptx.pop("mark")
                await _fence_dispatch_lease(holder)
                try:
                    res = await mail_client.call("POST", "/v1/notify", json=ptx, timeout=40.0)
                except Exception as exc:
                    res = {"status": "failed", "reason": type(exc).__name__}
                if res.get("status") == "sent":
                    apply_mark(cst, mark, now)
                    sent_by["chat"] += 1
                    cst.pop("_id", None)
                    await db[_STATE].update_one({"_id": CHAT_STATE_ID}, {"$set": cst}, upsert=True)
                else:
                    failed_by["chat"] += 1
                    logger.warning("chat notification not sent (%s)", res.get("reason"))
                    break
            cst.pop("_id", None)
            await db[_STATE].update_one({"_id": CHAT_STATE_ID}, {"$set": cst}, upsert=True)

        # ME-6: SNMP traps (only when a trap destination is set and enabled).
        try:
            snmp_cfg = await mail_client.call("GET", "/v1/snmp")
        except Exception:
            logger.warning("SNMP settings unreadable; traps skipped this round", exc_info=True)
            snmp_cfg = {}
        if snmp_cfg.get("enabled"):
            sstate = await db[_STATE].find_one({"_id": SNMP_STATE_ID})
            posts, sst = chat_plan(sstate, [dict(i) for i in items], now)
            by_id = {i["id"]: i for i in items}
            for ptx in posts:
                mark = ptx.pop("mark")
                if mark[0] != "imm":
                    # Resolve/cleared notices are chat-only; SNMP traps stay open-occurrence.
                    apply_mark(sst, mark, now)
                    continue
                it = by_id.get(mark[1], {})
                payload = {"title": ptx["title"], "severity": it.get("severity", "critical"),
                           "category": it.get("category") or "system", "key": mark[1], "state": "open",
                           "idempotency_key": f"snmp:{mark[1]}:{mark[2]}"}
                await _fence_dispatch_lease(holder)
                try:
                    res = await mail_client.call("POST", "/v1/snmp/trap", json=payload, timeout=20.0)
                except Exception as exc:
                    res = {"status": "failed", "reason": type(exc).__name__}
                if res.get("status") == "sent":
                    apply_mark(sst, mark, now)
                    sent_by["snmp"] += 1
                    sst.pop("_id", None)
                    await db[_STATE].update_one({"_id": SNMP_STATE_ID}, {"$set": sst}, upsert=True)
                else:
                    failed_by["snmp"] += 1
                    logger.warning("SNMP trap not sent (%s)", res.get("reason"))
                    break
            sst.pop("_id", None)
            await db[_STATE].update_one({"_id": SNMP_STATE_ID}, {"$set": sst}, upsert=True)
    except _LeaseLost:
        sent = sum(sent_by.values())
        logger.info("notify dispatch lease lost for holder=%s; aborting tick (sent=%s)", holder, sent)
        return {"sent": sent, "failed": sum(failed_by.values())}

    for channel, name, what in _CHANNEL_FAILING:
        if failed_by[channel]:
            await inbox.upsert_firing(
                f"sidecar:{name}", source="sidecar", name=name,
                severity="critical", summary=f"{failed_by[channel]} {what} could not be sent",
            )
        elif sent_by[channel]:
            await inbox.resolve(f"sidecar:{name}")
    return {"sent": sum(sent_by.values()), "failed": sum(failed_by.values())}



# Consecutive dispatch_tick exceptions before surfacing sidecar:alert.dispatch_crashing.
# Separate from sidecar:alert.delivery_failing (mail send failures in run_once).
_DISPATCH_FAIL_STREAK_ALERT = 3
_DISPATCH_CRASHING_KEY = "sidecar:alert.dispatch_crashing"
_DISPATCH_CRASHING_NAME = "alert.dispatch_crashing"


async def notify_dispatch_task() -> None:
    interval = max(15, int(os.getenv("NOTIFY_DISPATCH_SECONDS", "30") or 30))
    holder = uuid.uuid4().hex
    fail_streak = 0
    while True:
        if database.shutdown_event is not None and database.shutdown_event.is_set():
            return
        await asyncio.sleep(interval)
        try:
            await dispatch_tick(holder)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            fail_streak += 1
            logger.warning("notification dispatch failed", exc_info=True)
            if fail_streak >= _DISPATCH_FAIL_STREAK_ALERT:
                try:
                    await inbox.upsert_firing(
                        _DISPATCH_CRASHING_KEY,
                        source="sidecar",
                        name=_DISPATCH_CRASHING_NAME,
                        severity="critical",
                        summary=f"Alert sending is failing: {type(exc).__name__}",
                    )
                except Exception:
                    logger.warning("failed to record dispatch failure alert", exc_info=True)
            continue
        if fail_streak >= _DISPATCH_FAIL_STREAK_ALERT:
            try:
                await inbox.resolve(_DISPATCH_CRASHING_KEY)
            except Exception:
                logger.warning("failed to clear dispatch failure alert", exc_info=True)
        fail_streak = 0
