"""W3-N25c round 2–4 / F-347: alert delivery (mail/chat/SNMP) while Redis is down.

Round 1 wrote EdgePolicyChangeLag to Mongo during a Redis outage. Delivery still stopped
because ``notify_dispatch`` is a Redis-leader-only task and demotion cancels it.

Acceptance:
- Lease holder sends EdgePolicyChangeLag mail/chat exactly once while Redis is down.
- Two concurrent dispatchers → one send.
- Lease expiry → takeover, still one send for the occurrence.
- Redis back → no duplicate send of the same occurrence.
- Mid-tick fence: holder paused past expiry does not send after peer takeover; a sent
  item is never resent; lease expiry uses Mongo ``$$NOW`` (HA clock skew).
- Round 4: production fences/acquires use Mongo ``$$NOW`` only (never the planning
  ``now``); a tick with frozen planning time cannot keep sending after server expiry;
  a ±10 min skewed client clock cannot extend or steal the lease.
"""

from __future__ import annotations

import asyncio
import copy
import inspect
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.notifications import dispatch, preferences
from sidecar.app.notifications import inbox
from sidecar.tests.test_n25c_edge_policy_lag_redis_down import DownRedis

STARTS_AT = datetime(2026, 12, 8, 16, 33, 35, tzinfo=UTC)
NOW = datetime(2026, 12, 8, 16, 34, 0, tzinfo=UTC)
FP = "adcc364211fc64a0"
INBOX_ID = f"am:{FP}"
TITLE = "A block or allow change has not reached the proxy yet"
UID = "admin-1"
# mail/client.py:45 — send() → /v1/send timeout; lease TTL must exceed this bound.
LONGEST_SINGLE_SEND_BOUND_SECONDS = 90
# Dead-holder takeover bound stated in dispatch.py and the W3-N25c r3 release note (150 s).
DEAD_HOLDER_TAKEOVER_BOUND_SECONDS = 150


def _bson_type_name(val: Any, *, missing: bool) -> str:
    """Mongo ``$type`` string for FakeColl (lease acquire typed expires_at checks)."""
    if missing:
        return "missing"
    if val is None:
        return "null"
    if isinstance(val, datetime):
        return "date"
    if isinstance(val, bool):
        return "bool"
    if isinstance(val, int):
        return "int"
    if isinstance(val, float):
        return "double"
    if isinstance(val, str):
        return "string"
    if isinstance(val, list):
        return "array"
    if isinstance(val, dict):
        return "object"
    return type(val).__name__


def _safe_cmp(op: str, a: Any, b: Any) -> bool:
    """Compare like mongod without raising on mixed BSON types (treat as not matching)."""
    if a is None or b is None:
        return False
    try:
        if op == "lte":
            return a <= b
        if op == "gt":
            return a > b
    except TypeError:
        return False
    return False


def _eval_agg(expr: Any, doc: dict, server_now: datetime) -> Any:
    """Evaluate a tiny subset of Mongo aggregation expressions (lease $$NOW path)."""
    if expr == "$$NOW":
        return server_now
    if isinstance(expr, str) and expr.startswith("$") and not expr.startswith("$$"):
        return doc.get(expr[1:])
    if isinstance(expr, dict):
        if "$type" in expr:
            field_expr = expr["$type"]
            if isinstance(field_expr, str) and field_expr.startswith("$") and not field_expr.startswith("$$"):
                key = field_expr[1:]
                missing = key not in doc
                val = None if missing else doc[key]
                return _bson_type_name(val, missing=missing)
            val = _eval_agg(field_expr, doc, server_now)
            return _bson_type_name(val, missing=False)
        if "$lte" in expr:
            a, b = (_eval_agg(x, doc, server_now) for x in expr["$lte"])
            return _safe_cmp("lte", a, b)
        if "$gt" in expr:
            a, b = (_eval_agg(x, doc, server_now) for x in expr["$gt"])
            return _safe_cmp("gt", a, b)
        if "$eq" in expr:
            a, b = (_eval_agg(x, doc, server_now) for x in expr["$eq"])
            return a == b
        if "$or" in expr:
            return any(bool(_eval_agg(x, doc, server_now)) for x in expr["$or"])
        if "$and" in expr:
            return all(bool(_eval_agg(x, doc, server_now)) for x in expr["$and"])
        if "$not" in expr:
            inner = expr["$not"]
            # Mongo: {$not: [<expr>]} or {$not: <expr>}
            if isinstance(inner, list):
                inner = inner[0] if inner else False
            return not bool(_eval_agg(inner, doc, server_now))
        if "$cond" in expr:
            cond = expr["$cond"]
            if isinstance(cond, list):
                predicate, then_v, else_v = cond[0], cond[1], cond[2]
            else:
                predicate, then_v, else_v = cond["if"], cond["then"], cond["else"]
            return _eval_agg(then_v if bool(_eval_agg(predicate, doc, server_now)) else else_v, doc, server_now)
        if "$add" in expr:
            parts = [_eval_agg(p, doc, server_now) for p in expr["$add"]]
            out = parts[0]
            for p in parts[1:]:
                if isinstance(out, datetime) and isinstance(p, (int, float)):
                    out = out + timedelta(milliseconds=p)
                else:
                    out = out + p
            return out
    return expr


def _filter_has_expr(node: Any) -> bool:
    """True when a query predicate contains ``$expr`` anywhere (incl. inside ``$or``)."""
    if isinstance(node, dict):
        if "$expr" in node:
            return True
        return any(_filter_has_expr(v) for v in node.values())
    if isinstance(node, list):
        return any(_filter_has_expr(v) for v in node)
    return False


def _match(doc: dict, flt: dict, server_now: datetime | None = None) -> bool:
    """Minimal Mongo filter matcher for lease + dispatch fakes."""
    if not flt:
        return True
    now = server_now or datetime.now(UTC)
    if "$or" in flt:
        rest = {k: v for k, v in flt.items() if k != "$or"}
        if rest and not _match(doc, rest, server_now=now):
            return False
        return any(_match(doc, branch, server_now=now) for branch in flt["$or"])
    if "$expr" in flt:
        if not bool(_eval_agg(flt["$expr"], doc, now)):
            return False
        rest = {k: v for k, v in flt.items() if k != "$expr"}
        return (not rest) or _match(doc, rest, server_now=now)
    for k, v in flt.items():
        if k == "$expr":
            continue
        cur = doc.get(k)
        if isinstance(v, dict):
            if "$ne" in v and cur == v["$ne"]:
                return False
            if "$in" in v and cur not in v["$in"]:
                return False
            if "$lte" in v:
                if cur is None:
                    return False
                if cur > v["$lte"]:
                    return False
            if "$exists" in v:
                exists = k in doc
                if bool(v["$exists"]) != exists:
                    return False
            # ignore unknown operators for other branches
            ops = set(v) - {"$ne", "$in", "$lte", "$exists", "$gte", "$gt", "$lt"}
            if ops and not any(op in ("$lte", "$exists", "$ne", "$in") for op in v):
                pass
        elif cur != v:
            return False
    return True


class _Cursor:
    def __init__(self, rows: list[dict]):
        self.rows = rows

    def sort(self, key, direction):
        self.rows.sort(key=lambda r: r.get(key), reverse=direction < 0)
        return self

    def limit(self, n):
        self.rows = self.rows[:n]
        return self

    async def to_list(self, length=None):
        return self.rows[:length] if length is not None else self.rows

    def __aiter__(self):
        self._it = iter(self.rows)
        return self

    async def __anext__(self):
        try:
            return next(self._it)
        except StopIteration:
            raise StopAsyncIteration from None


class FakeColl:
    """Motor-ish collection with atomic find_one_and_update (lease), incl. $$NOW pipelines."""

    def __init__(self) -> None:
        self.docs: dict[Any, dict] = {}
        self._lock = asyncio.Lock()
        # When set, aggregation $$NOW and $expr lease comparisons use this instant.
        self.server_now: datetime | None = None

    def _now(self) -> datetime:
        return self.server_now if self.server_now is not None else datetime.now(UTC)

    async def find_one(self, flt, projection=None):
        async with self._lock:
            for d in self.docs.values():
                if _match(d, flt, server_now=self._now()):
                    return copy.deepcopy(d)
            return None

    async def update_one(self, flt, update, upsert=False):
        async with self._lock:
            return self._update_one_unlocked(flt, update, upsert=upsert)

    def _apply_update(self, target: dict, update: Any) -> None:
        if isinstance(update, list):
            now = self._now()
            for stage in update:
                if not isinstance(stage, dict) or "$set" not in stage:
                    raise AssertionError(f"unsupported pipeline stage: {stage!r}")
                for k, v in stage["$set"].items():
                    target[k] = _eval_agg(v, target, now)
            return
        for v in update.values():
            assert isinstance(v, dict)
        target.update(update.get("$set", {}))
        for k, n in update.get("$inc", {}).items():
            target[k] = target.get(k, 0) + n
        for k in update.get("$unset", {}):
            target.pop(k, None)

    def _update_one_unlocked(self, flt, update, upsert=False):
        target = next((d for d in self.docs.values() if _match(d, flt, server_now=self._now())), None)
        inserted = False
        if target is None:
            if not upsert:
                return SimpleNamespace(modified_count=0, matched_count=0)
            _id = flt.get("_id")
            if _id is None:
                raise AssertionError("upsert without _id")
            target = {"_id": _id}
            self.docs[_id] = target
            inserted = True
        if inserted and isinstance(update, dict):
            target.update(update.get("$setOnInsert", {}))
        self._apply_update(target, update)
        return SimpleNamespace(modified_count=1, matched_count=1)

    async def find_one_and_update(self, flt, update, upsert=False, return_document=None, **_kw):
        # Real mongod 8: QueryFeatureNotAllowed code=224 when $expr is in an upsert filter.
        if upsert and _filter_has_expr(flt):
            from pymongo.errors import OperationFailure

            raise OperationFailure(
                "$expr is not allowed in the query predicate for an upsert",
                code=224,
            )
        async with self._lock:
            target = next((d for d in self.docs.values() if _match(d, flt, server_now=self._now())), None)
            if target is None:
                if not upsert:
                    return None
                _id = flt.get("_id")
                if _id is None:
                    raise AssertionError("upsert without _id")
                if _id in self.docs:
                    # Existing doc did not match filter (active foreign lease).
                    from pymongo.errors import DuplicateKeyError

                    raise DuplicateKeyError("E11000 duplicate key")
                target = {"_id": _id}
                self.docs[_id] = target
                if isinstance(update, dict):
                    target.update(update.get("$setOnInsert", {}))
            self._apply_update(target, update)
            return copy.deepcopy(target)

    async def insert_one(self, doc):
        async with self._lock:
            _id = doc["_id"]
            if _id in self.docs:
                from pymongo.errors import DuplicateKeyError

                raise DuplicateKeyError("E11000 duplicate key")
            self.docs[_id] = copy.deepcopy(doc)
            return SimpleNamespace(inserted_id=_id)

    def find(self, flt, projection=None):
        now = self._now()
        return _Cursor([copy.deepcopy(d) for d in self.docs.values() if _match(d, flt, server_now=now)])


class FakeDB:
    def __init__(self) -> None:
        self._cols: dict[str, FakeColl] = {}

    def __getitem__(self, name: str) -> FakeColl:
        if name not in self._cols:
            self._cols[name] = FakeColl()
        return self._cols[name]

    def set_server_now(self, when: datetime) -> None:
        """Drive Mongo $$NOW for every collection (lease expiry comparisons)."""
        for col in self._cols.values():
            col.server_now = when
        # Ensure lease coll exists so later ops inherit the clock even if empty.
        self[dispatch._LEASE_COLL].server_now = when


class FakeMongoAnchor:
    """``database.mongo_collection.database[...]`` anchor used by dispatch.run_once."""

    def __init__(self, db: FakeDB) -> None:
        self.database = db


@pytest.fixture
def redis_down(monkeypatch: pytest.MonkeyPatch) -> DownRedis:
    down = DownRedis()
    monkeypatch.setattr(database_mod, "redis_client", down)
    monkeypatch.setattr(database_mod, "background_leader", False)
    return down


@pytest.fixture
def fake_db(monkeypatch: pytest.MonkeyPatch) -> FakeDB:
    db = FakeDB()
    # Default Mongo $$NOW to the suite's frozen NOW so lease acquires (always
    # server-clocked) stay aligned with planning-now assertions in r2/r3 tests.
    db.set_server_now(NOW)
    monkeypatch.setattr(database_mod, "mongo_collection", FakeMongoAnchor(db))
    return db


def _seed_lag_row(db: FakeDB, *, first_seen: datetime = STARTS_AT) -> None:
    db["notifications_inbox"].docs[INBOX_ID] = {
        "_id": INBOX_ID,
        "source": "alertmanager",
        "name": "EdgePolicyChangeLag",
        "severity": "warning",
        "state": inbox.OPEN,
        "category": "system",
        "title": TITLE,
        "summary": TITLE,
        "count": 1,
        "first_seen": first_seen,
        "opened_at": first_seen,
        "last_seen": first_seen,
    }
    prefs = preferences.normalize(
        {"email": "ops@customer.test", "categories": {"system": {"frequency": "immediate"}}}
    )
    prefs["_id"] = UID
    db[preferences._COLLECTION].docs[UID] = prefs
    # Baseline so digests do not fire; created before the lag row opened.
    baseline = {
        "created_at": first_seen - timedelta(days=1),
        "imm": {},
        "imm_at": {},
        "slot": {},
        "hour": {},
    }
    db[dispatch._STATE].docs[UID] = {"_id": UID, **baseline}
    # Chat/SNMP share the same occurrence planner; seed their created_at in the past
    # so the outage-time lag row is not treated as a first-run baseline.
    db[dispatch._STATE].docs[dispatch.CHAT_STATE_ID] = {"_id": dispatch.CHAT_STATE_ID, **copy.deepcopy(baseline)}
    db[dispatch._STATE].docs[dispatch.SNMP_STATE_ID] = {"_id": dispatch.SNMP_STATE_ID, **copy.deepcopy(baseline)}


def _patch_mail(monkeypatch: pytest.MonkeyPatch, sends: list[dict]) -> None:
    async def send(**payload: Any) -> dict[str, Any]:
        sends.append({"channel": "mail", **payload})
        return {"status": "sent"}

    async def call(method: str, path: str, **kwargs: Any) -> Any:
        body = kwargs.get("json") or {}
        if method == "GET" and path == "/v1/chat":
            return {"channels": [{"index": 0, "label": "slack://x/••••"}]}
        if method == "POST" and path == "/v1/notify":
            sends.append({"channel": "chat", **body})
            return {"status": "sent"}
        if method == "GET" and path == "/v1/snmp":
            return {"enabled": True, "host": "10.213.0.50", "port": 162}
        if method == "POST" and path == "/v1/snmp/trap":
            sends.append({"channel": "snmp", **body})
            return {"status": "sent"}
        raise AssertionError(f"unexpected mail_client.call {method} {path}")

    monkeypatch.setattr("sidecar.app.mail.client.send", send)
    monkeypatch.setattr("sidecar.app.mail.client.call", call)
    monkeypatch.setattr("sidecar.app.mail.client.enabled", lambda: True)


def test_notify_dispatch_is_not_cancelled_on_redis_leader_demotion() -> None:
    """Demotion cancels _LEADER_BACKGROUND_TASK_NAMES; notify_dispatch must not be listed."""
    assert "notify_dispatch" not in app_main._LEADER_BACKGROUND_TASK_NAMES
    src = inspect.getsource(app_main.lifespan)
    assert "notify_dispatch_task" in src
    # Must start outside the Redis leader path (like inbox_am_sync).
    leader_src = inspect.getsource(app_main._start_leader_background_workers)
    assert "notify_dispatch_task" not in leader_src


@pytest.mark.asyncio
async def test_lease_holder_sends_lag_mail_and_chat_once_while_redis_down(
    fake_db: FakeDB, redis_down: DownRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_lag_row(fake_db)
    sends: list[dict] = []
    _patch_mail(monkeypatch, sends)

    out = await dispatch.dispatch_tick("holder-a", now=NOW)
    assert out is not None
    assert out["sent"] >= 2  # mail + chat (+ snmp)
    mail = [s for s in sends if s["channel"] == "mail"]
    chat = [s for s in sends if s["channel"] == "chat"]
    snmp = [s for s in sends if s["channel"] == "snmp"]
    assert len(mail) == 1
    assert TITLE in mail[0]["subject"] or TITLE in mail[0]["text"]
    assert mail[0]["idempotency_key"] == f"imm:{UID}:{INBOX_ID}:1"
    assert len(chat) == 1
    assert chat[0]["idempotency_key"] == f"chat:{INBOX_ID}:1"
    assert len(snmp) == 1
    assert snmp[0]["idempotency_key"] == f"snmp:{INBOX_ID}:1"

    # Same occurrence while Redis still down: lease holder must not double-send.
    sends.clear()
    again = await dispatch.dispatch_tick("holder-a", now=NOW + timedelta(seconds=30))
    assert again is not None
    assert again["sent"] == 0
    assert sends == []


@pytest.mark.asyncio
async def test_two_concurrent_dispatchers_send_once(
    fake_db: FakeDB, redis_down: DownRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_lag_row(fake_db)
    sends: list[dict] = []
    _patch_mail(monkeypatch, sends)
    gate = asyncio.Event()
    entered = 0
    real_run = dispatch.run_once

    async def slow_run_once(*args, **kwargs):
        nonlocal entered
        entered += 1
        await gate.wait()
        return await real_run(*args, **kwargs)

    monkeypatch.setattr(dispatch, "run_once", slow_run_once)

    async def contender(holder: str):
        return await dispatch.dispatch_tick(holder, now=NOW)

    t1 = asyncio.create_task(contender("holder-a"))
    # Let A acquire the lease and enter run_once before B races.
    for _ in range(50):
        await asyncio.sleep(0)
        if entered >= 1:
            break
    t2 = asyncio.create_task(contender("holder-b"))
    await asyncio.sleep(0)
    gate.set()
    r1, r2 = await asyncio.gather(t1, t2)
    winners = [r for r in (r1, r2) if r is not None]
    losers = [r for r in (r1, r2) if r is None]
    assert len(winners) == 1 and len(losers) == 1
    mail = [s for s in sends if s["channel"] == "mail"]
    chat = [s for s in sends if s["channel"] == "chat"]
    assert len(mail) == 1 and len(chat) == 1


@pytest.mark.asyncio
async def test_lease_expiry_allows_takeover_without_duplicate_send(
    fake_db: FakeDB, redis_down: DownRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_lag_row(fake_db)
    sends: list[dict] = []
    _patch_mail(monkeypatch, sends)

    first = await dispatch.dispatch_tick("holder-a", now=NOW)
    assert first is not None and first["sent"] >= 2
    assert len([s for s in sends if s["channel"] == "mail"]) == 1

    lease = fake_db[dispatch._LEASE_COLL].docs[dispatch._LEASE_ID]
    ttl = dispatch.LEASE_TTL_SECONDS
    # Per-send fencing: TTL must outlive the longest single outbound call (mail /v1/send = 90s).
    assert ttl > LONGEST_SINGLE_SEND_BOUND_SECONDS
    longest = getattr(dispatch, "LONGEST_SINGLE_SEND_SECONDS", LONGEST_SINGLE_SEND_BOUND_SECONDS)
    assert ttl > longest
    assert lease["expires_at"] <= NOW + timedelta(seconds=ttl)
    # Upper bound too: the stated dead-holder takeover bound is 150 s (W3-N25c r3), not "any TTL".
    assert ttl == DEAD_HOLDER_TAKEOVER_BOUND_SECONDS
    assert lease["expires_at"] == NOW + timedelta(seconds=DEAD_HOLDER_TAKEOVER_BOUND_SECONDS)

    # Dead holder: lease expires on Mongo $$NOW; B takes over. Occurrence already marked → no second send.
    sends.clear()
    after_expiry = NOW + timedelta(seconds=ttl + 1)
    fake_db.set_server_now(after_expiry)
    takeover = await dispatch.dispatch_tick("holder-b", now=after_expiry)
    assert takeover is not None
    assert takeover["sent"] == 0
    assert sends == []
    lease2 = fake_db[dispatch._LEASE_COLL].docs[dispatch._LEASE_ID]
    assert lease2["holder"] == "holder-b"

    # Active holder must not be stolen before expiry (server clock + optional test now= hook).
    held_at = after_expiry + timedelta(seconds=5)
    fake_db.set_server_now(held_at)
    assert await dispatch.try_hold_dispatch_lease("holder-b", now=held_at) is True
    assert await dispatch.try_hold_dispatch_lease("holder-a", now=held_at + timedelta(seconds=1)) is False
    stolen = await dispatch.dispatch_tick("holder-a", now=held_at + timedelta(seconds=1))
    assert stolen is None


@pytest.mark.asyncio
async def test_redis_recovery_does_not_duplicate_same_occurrence(
    fake_db: FakeDB, redis_down: DownRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_lag_row(fake_db)
    sends: list[dict] = []
    _patch_mail(monkeypatch, sends)

    out = await dispatch.dispatch_tick("holder-a", now=NOW)
    assert out is not None and out["sent"] >= 2
    mail_keys = [s["idempotency_key"] for s in sends if s["channel"] == "mail"]
    assert mail_keys == [f"imm:{UID}:{INBOX_ID}:1"]

    # Redis returns; another worker may become Redis leader — still one occurrence, one send.
    monkeypatch.setattr(database_mod, "background_leader", True)
    monkeypatch.setattr(database_mod, "redis_client", AsyncMock())
    sends.clear()
    again = await dispatch.dispatch_tick("holder-a", now=NOW + timedelta(minutes=1))
    assert again is not None
    assert again["sent"] == 0
    assert sends == []


@pytest.mark.asyncio
async def test_mid_tick_lease_loss_holder_stops_without_further_sends(
    fake_db: FakeDB, redis_down: DownRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After peer takeover mid-tick, former holder must not POST chat/SNMP (fence before send)."""
    _seed_lag_row(fake_db)
    sends: list[dict] = []
    stolen = False

    async def send(**payload: Any) -> dict[str, Any]:
        sends.append({"channel": "mail", **payload})
        return {"status": "sent"}

    async def call(method: str, path: str, **kwargs: Any) -> Any:
        nonlocal stolen
        body = kwargs.get("json") or {}
        if method == "GET" and path == "/v1/chat":
            # A finished mail. Peer took the lease (do not drain channels — A must self-stop).
            if not stolen:
                stolen = True
                ttl = dispatch.LEASE_TTL_SECONDS
                fake_db[dispatch._LEASE_COLL].docs[dispatch._LEASE_ID].update(
                    {
                        "holder": "holder-b",
                        "expires_at": NOW + timedelta(seconds=ttl + 60),
                        "renewed_at": NOW + timedelta(seconds=ttl + 1),
                    }
                )
            return {"channels": [{"index": 0, "label": "slack://x/••••"}]}
        if method == "POST" and path == "/v1/notify":
            sends.append({"channel": "chat", **body})
            return {"status": "sent"}
        if method == "GET" and path == "/v1/snmp":
            return {"enabled": True, "host": "10.213.0.50", "port": 162}
        if method == "POST" and path == "/v1/snmp/trap":
            sends.append({"channel": "snmp", **body})
            return {"status": "sent"}
        raise AssertionError(f"unexpected mail_client.call {method} {path}")

    monkeypatch.setattr("sidecar.app.mail.client.send", send)
    monkeypatch.setattr("sidecar.app.mail.client.call", call)
    monkeypatch.setattr("sidecar.app.mail.client.enabled", lambda: True)

    out_a = await dispatch.dispatch_tick("holder-a", now=NOW)
    assert out_a is not None
    assert stolen is True
    mail = [s for s in sends if s["channel"] == "mail"]
    chat = [s for s in sends if s["channel"] == "chat"]
    snmp = [s for s in sends if s["channel"] == "snmp"]
    assert len(mail) == 1
    assert chat == [], f"former holder sent chat after peer took lease: {chat!r}"
    assert snmp == [], f"former holder sent snmp after peer took lease: {snmp!r}"


@pytest.mark.asyncio
async def test_sent_mail_not_resent_after_mid_tick_takeover(
    fake_db: FakeDB, redis_down: DownRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    """First mail mark must be durable before the next send so a mid-tick takeover cannot SMTP it again."""
    _seed_lag_row(fake_db)
    # Second system occurrence → two mails in one user loop (end-of-loop write is not enough).
    other_id = "am:bbbbbbbbbbbbbbbb"
    fake_db["notifications_inbox"].docs[other_id] = {
        **copy.deepcopy(fake_db["notifications_inbox"].docs[INBOX_ID]),
        "_id": other_id,
        "name": "EdgePolicyChangeLag",
        "title": "second lag row",
        "summary": "second lag row",
    }
    sends: list[dict] = []
    mail_count = 0

    async def send(**payload: Any) -> dict[str, Any]:
        nonlocal mail_count
        mail_count += 1
        sends.append({"channel": "mail", **payload})
        if mail_count == 1:
            # After first SMTP returns, mark must be written before the next fence/send.
            # Peer takes the lease so A must stop; B delivers the remaining occurrence.
            ttl = dispatch.LEASE_TTL_SECONDS
            fake_db[dispatch._LEASE_COLL].docs[dispatch._LEASE_ID].update(
                {
                    "holder": "holder-b",
                    "expires_at": NOW + timedelta(seconds=ttl + 60),
                    "renewed_at": NOW + timedelta(seconds=1),
                }
            )
        return {"status": "sent"}

    async def call(method: str, path: str, **kwargs: Any) -> Any:
        if method == "GET" and path == "/v1/chat":
            return {"channels": []}  # mail-only scenario
        if method == "GET" and path == "/v1/snmp":
            return {"enabled": False}
        raise AssertionError(f"unexpected mail_client.call {method} {path}")

    monkeypatch.setattr("sidecar.app.mail.client.send", send)
    monkeypatch.setattr("sidecar.app.mail.client.call", call)
    monkeypatch.setattr("sidecar.app.mail.client.enabled", lambda: True)

    out_a = await dispatch.dispatch_tick("holder-a", now=NOW)
    assert out_a is not None
    st = fake_db[dispatch._STATE].docs.get(UID) or {}
    marked = st.get("imm", {})
    assert int(marked.get(INBOX_ID, 0)) >= 1 or int(marked.get(other_id, 0)) >= 1, (
        f"first mail mark not persisted before next send: {marked!r}"
    )
    assert len(sends) == 1, f"A must stop after lease loss: {sends!r}"

    out_b = await dispatch.dispatch_tick("holder-b", now=NOW + timedelta(seconds=2))
    assert out_b is not None
    mail = [s for s in sends if s["channel"] == "mail"]
    keys = [s["idempotency_key"] for s in mail]
    assert len(keys) == len(set(keys)), f"duplicate mail sends after takeover: {keys!r}"
    assert len(keys) == 2
    assert {f"imm:{UID}:{INBOX_ID}:1", f"imm:{UID}:{other_id}:1"} == set(keys)


@pytest.mark.asyncio
async def test_lease_expiry_uses_mongo_server_now_not_skewed_client_clock(
    fake_db: FakeDB, redis_down: DownRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    """HA: lease expiry must follow Mongo $$NOW, not a skewed sidecar wall clock."""
    fake_db.set_server_now(NOW)
    assert await dispatch.try_hold_dispatch_lease("holder-a") is True
    lease = fake_db[dispatch._LEASE_COLL].docs[dispatch._LEASE_ID]
    assert lease["holder"] == "holder-a"
    # Expiry must have been stamped from server clock ($$NOW + TTL), not client datetime.now.
    ttl = dispatch.LEASE_TTL_SECONDS
    assert lease["expires_at"] == NOW + timedelta(seconds=ttl)

    # Client wall clock is far ahead (would think the lease expired); server says it has not.
    skewed_client = NOW + timedelta(seconds=ttl + 10_000)

    class _SkewedDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return skewed_client if tz is None else skewed_client.astimezone(tz)

    monkeypatch.setattr(dispatch, "datetime", _SkewedDateTime)
    # Production path: no now= override — must consult server clock and refuse the steal.
    assert await dispatch.try_hold_dispatch_lease("holder-b") is False
    assert fake_db[dispatch._LEASE_COLL].docs[dispatch._LEASE_ID]["holder"] == "holder-a"

    # Advance Mongo server time past expiry → takeover succeeds even if client clock is behind.
    fake_db.set_server_now(NOW + timedelta(seconds=ttl + 1))
    behind_client = NOW - timedelta(hours=1)

    class _BehindDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return behind_client if tz is None else behind_client.astimezone(tz)

    monkeypatch.setattr(dispatch, "datetime", _BehindDateTime)
    assert await dispatch.try_hold_dispatch_lease("holder-b") is True
    assert fake_db[dispatch._LEASE_COLL].docs[dispatch._LEASE_ID]["holder"] == "holder-b"


@pytest.mark.asyncio
async def test_frozen_planning_now_fence_fails_when_server_past_expiry(
    fake_db: FakeDB, redis_down: DownRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    """r4 (a): planning ``now`` frozen at tick start; when Mongo $$NOW passes expiry the
    mid-tick fence must fail and no further chat/SNMP may be sent (stale planning clock
    must not keep renewing an already-expired lease)."""
    fake_db.set_server_now(NOW)
    _seed_lag_row(fake_db)
    sends: list[dict] = []
    ttl = dispatch.LEASE_TTL_SECONDS

    async def send(**payload: Any) -> dict[str, Any]:
        sends.append({"channel": "mail", **payload})
        # Wall/planning time stays at NOW (dispatch_tick now=NOW); only Mongo moves.
        fake_db.set_server_now(NOW + timedelta(seconds=ttl + 1))
        return {"status": "sent"}

    async def call(method: str, path: str, **kwargs: Any) -> Any:
        body = kwargs.get("json") or {}
        if method == "GET" and path == "/v1/chat":
            return {"channels": [{"index": 0, "label": "slack://x/••••"}]}
        if method == "POST" and path == "/v1/notify":
            sends.append({"channel": "chat", **body})
            return {"status": "sent"}
        if method == "GET" and path == "/v1/snmp":
            return {"enabled": True, "host": "10.213.0.50", "port": 162}
        if method == "POST" and path == "/v1/snmp/trap":
            sends.append({"channel": "snmp", **body})
            return {"status": "sent"}
        raise AssertionError(f"unexpected mail_client.call {method} {path}")

    monkeypatch.setattr("sidecar.app.mail.client.send", send)
    monkeypatch.setattr("sidecar.app.mail.client.call", call)
    monkeypatch.setattr("sidecar.app.mail.client.enabled", lambda: True)

    # Frozen planning clock at tick start (the r3 bug path passed this into every fence).
    out = await dispatch.dispatch_tick("holder-a", now=NOW)
    assert out is not None
    mail = [s for s in sends if s["channel"] == "mail"]
    chat = [s for s in sends if s["channel"] == "chat"]
    snmp = [s for s in sends if s["channel"] == "snmp"]
    assert len(mail) == 1
    assert chat == [], f"fence must stop chat after server-side expiry: {chat!r}"
    assert snmp == [], f"fence must stop snmp after server-side expiry: {snmp!r}"
    # Lease must still show holder-a (no peer) but expired on the server clock — fence
    # refused to renew with the frozen planning now.
    lease = fake_db[dispatch._LEASE_COLL].docs[dispatch._LEASE_ID]
    assert lease["holder"] == "holder-a"
    assert lease["expires_at"] <= NOW + timedelta(seconds=ttl)


@pytest.mark.asyncio
async def test_skewed_client_clock_cannot_extend_or_steal_lease(
    fake_db: FakeDB, redis_down: DownRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    """r4 (b): ±10 min skewed sidecar wall clock must not extend or steal via production path."""
    fake_db.set_server_now(NOW)
    ttl = dispatch.LEASE_TTL_SECONDS
    _seed_lag_row(fake_db)
    sends: list[dict] = []
    _patch_mail(monkeypatch, sends)

    ahead = NOW + timedelta(minutes=10)
    behind = NOW - timedelta(minutes=10)

    # Tick with planning now skewed +10 min (r3 bug: fences reused that client value).
    out = await dispatch.dispatch_tick("holder-a", now=ahead)
    assert out is not None and out["sent"] >= 1
    lease = fake_db[dispatch._LEASE_COLL].docs[dispatch._LEASE_ID]
    assert lease["holder"] == "holder-a"
    # Renewals/acquires must stamp Mongo $$NOW, not planning now (+10 min).
    assert lease["expires_at"] == NOW + timedelta(seconds=ttl), (
        f"skewed +10m planning now must not extend lease: got {lease['expires_at']!r}"
    )
    assert lease["expires_at"] != ahead + timedelta(seconds=ttl)

    # Production acquire (no now=): +10 min client datetime.now must not steal.
    class _AheadDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return ahead if tz is None else ahead.astimezone(tz)

    monkeypatch.setattr(dispatch, "datetime", _AheadDateTime)
    assert await dispatch.try_hold_dispatch_lease("holder-b") is False
    assert fake_db[dispatch._LEASE_COLL].docs[dispatch._LEASE_ID]["holder"] == "holder-a"

    class _BehindDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return behind if tz is None else behind.astimezone(tz)

    monkeypatch.setattr(dispatch, "datetime", _BehindDateTime)
    # −10 min client must not steal while server says unexpired.
    assert await dispatch.try_hold_dispatch_lease("holder-b") is False
    assert fake_db[dispatch._LEASE_COLL].docs[dispatch._LEASE_ID]["holder"] == "holder-a"

    # −10 min planning now on a fresh tick must not help a peer steal before server expiry.
    stolen = await dispatch.dispatch_tick("holder-b", now=behind)
    assert stolen is None
    assert fake_db[dispatch._LEASE_COLL].docs[dispatch._LEASE_ID]["holder"] == "holder-a"

    # After real server expiry, takeover works even if client/planning clock is 10 min behind.
    fake_db.set_server_now(NOW + timedelta(seconds=ttl + 1))
    assert await dispatch.try_hold_dispatch_lease("holder-b") is True
    assert fake_db[dispatch._LEASE_COLL].docs[dispatch._LEASE_ID]["holder"] == "holder-b"
