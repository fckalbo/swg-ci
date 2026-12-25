"""W11 s4 test doubles: an in-memory Mongo with sessions and transactions, and a trail spy.

``FakeMongo`` keeps the collections the rule routes write (``identity_rules``, ``identity_rules_rev`` and the
write receipts ``identity_rule_writes``) and the one client they hang from (``coll.database.client``, as
Motor). A write made with a session inside ``with_transaction`` is journaled and undone when the transaction
aborts (a timeout's cancellation included), as a replica-set transaction is; a write made outside one is applied
and recorded in ``outside_writes`` (the tests require none), except the fence's abandoned markers, which go
through ``with_options`` and are recorded in ``fence_writes`` with their write concern. The unique index of
``identity_rules`` and every ``_id`` raise pymongo's ``DuplicateKeyError``.

Conflicts (round 2a, case g): as Mongo's snapshot isolation, a transaction that writes a document another open
transaction has written, or that a transaction committed after this one started, fails with a
``TransientTransactionError`` write conflict; ``with_transaction`` then runs the callback again, as Motor does.
Every op yields to the event loop first, so two writes started together interleave.

``fail`` injects a store error before an op runs (``("identity_rule_writes", "fence")`` for the marker insert);
``hooks`` run a callable before an op (a concurrent writer); ``delays`` sleep before an op, and
``delays["after_commit"]`` after a commit (a commit that lands, then the answer is late). ``events`` is shared
with ``TrailSpy``: the order of trail rows and Mongo writes is what the trail-first tests read.

In flight (grok P3, round 2b): as in Mongo, a non-transactional insert on an ``_id`` an open transaction holds
waits until that transaction commits (then a duplicate key) or aborts (then it inserts), bounded by the caller's
own timeout. ``server_holds`` (an async callable answering ``"commit"`` or ``"abort"``) keeps a transaction
whose client gave up during its commit open on the "server" until the callable answers.

Round 2b: ``identity_rule_exceptions`` (D1) and ``update_one``; queries also take ``$lt``, ``$lte``, ``$gte``,
``$nin``, and ``None`` matches a missing field, as Mongo does.

W11 M6 (the rev floor): ``find_one_and_update`` also takes an update pipeline of ``$set`` stages, with the
aggregation operators ``$max``, ``$min``, ``$add`` and ``$ifNull`` and ``"$field"`` paths, as Mongo 4.2+ does; any
other stage or operator raises, so the fake never answers for one it does not model. ``$add`` on a value that is
not a number is an ``OperationFailure``, as in Mongo.
"""

from __future__ import annotations

import asyncio
import copy
from typing import Any, Callable

from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError, OperationFailure

_MISSING = object()
_NUMBER = (int, float)


def _expr(expr: Any, doc: dict[str, Any]) -> Any:
    """One aggregation expression on ``doc`` (the stage's input), for the operators the rule counter uses."""
    if isinstance(expr, str) and expr.startswith("$"):
        return doc.get(expr[1:])
    if isinstance(expr, dict):
        if len(expr) != 1:
            raise NotImplementedError(f"fake pipeline: expression {expr!r}")
        ((op, args),) = expr.items()
        vals = [_expr(a, doc) for a in args]
        if op == "$ifNull":
            return next((v for v in vals[:-1] if v is not None), vals[-1])
        if op == "$add":
            if any(not isinstance(v, _NUMBER) or isinstance(v, bool) for v in vals):
                raise OperationFailure("$add only supports numeric types (fake)", code=14)
            return sum(vals)
        if op in ("$max", "$min"):
            present = [v for v in vals if v is not None]
            if not present:
                return None
            return max(present) if op == "$max" else min(present)
        raise NotImplementedError(f"fake pipeline: operator {op}")
    if isinstance(expr, list):
        raise NotImplementedError("fake pipeline: an array literal")
    return expr


def _pipeline(stages: list[dict[str, Any]], doc: dict[str, Any]) -> dict[str, Any]:
    out = doc
    for stage in stages:
        if set(stage) != {"$set"}:
            raise NotImplementedError(f"fake pipeline: stage {sorted(stage)}")
        out = {**out, **{field: _expr(e, out) for field, e in stage["$set"].items()}}
    return out

UNIQUE_FIELDS = ("tenant_id", "scope", "subject", "target.kind", "target.value", "target.subdomains")


def _get(doc: dict[str, Any], path: str) -> Any:
    cur: Any = doc
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return _MISSING
        cur = cur[part]
    return cur


def _matches(doc: dict[str, Any], query: dict[str, Any]) -> bool:
    for path, want in query.items():
        have = _get(doc, path)
        if isinstance(want, dict) and want and all(k.startswith("$") for k in want):
            for op, arg in want.items():
                if op == "$ne":
                    if have is not _MISSING and have == arg:
                        return False
                elif op == "$gt":
                    if have is _MISSING or not have > arg:
                        return False
                elif op == "$exists":
                    if (have is not _MISSING) != bool(arg):
                        return False
                elif op == "$in":
                    if have is _MISSING or have not in arg:
                        return False
                elif op == "$nin":
                    if have is not _MISSING and have in arg:
                        return False
                elif op in ("$lt", "$lte", "$gte"):
                    if have is _MISSING or have is None or type(have) is not type(arg):
                        return False
                    if not {"$lt": have < arg, "$lte": have <= arg, "$gte": have >= arg}[op]:
                        return False
                else:  # pragma: no cover - a query the routes do not send
                    raise AssertionError(f"FakeMongo: operator {op} not modelled")
        elif want is None:
            if have is not _MISSING and have is not None:
                return False
        elif have is _MISSING or have != want:
            return False
    return True


def write_conflict() -> OperationFailure:
    return OperationFailure(
        "WriteConflict (test)",
        code=112,
        details={"code": 112, "errmsg": "WriteConflict (test)", "errorLabels": ["TransientTransactionError"]},
    )


class _Result:
    def __init__(self, **kw: Any) -> None:
        self.__dict__.update(kw)


class FakeCursor:
    def __init__(self, coll: "FakeCollection", query: dict[str, Any]) -> None:
        self._coll = coll
        self._query = query
        self._sort: tuple[str, int] | None = None
        self._limit: int | None = None

    def sort(self, key: str, direction: int = 1) -> "FakeCursor":
        self._sort = (key, direction)
        return self

    def limit(self, n: int) -> "FakeCursor":
        self._limit = n
        return self

    async def to_list(self, length: int | None = None) -> list[dict[str, Any]]:
        await self._coll._before("find")
        rows = [copy.deepcopy(d) for d in self._coll.docs.values() if _matches(d, self._query)]
        if self._sort is not None:
            key, direction = self._sort
            rows.sort(key=lambda d: d.get(key), reverse=direction < 0)
        cap = min(x for x in (self._limit, length) if x is not None) if (self._limit or length) else None
        return rows[:cap] if cap is not None else rows


class FakeSession:
    _seq = 0

    def __init__(self, mongo: "FakeMongo") -> None:
        self.mongo = mongo
        self.journal: list[Callable[[], None]] | None = None
        self.written: set[tuple[str, Any]] = set()
        self.start_seq = 0
        self.ended: asyncio.Event | None = None
        FakeSession._seq += 1
        self.id = FakeSession._seq

    async def __aenter__(self) -> "FakeSession":
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False

    @property
    def in_transaction(self) -> bool:
        return self.journal is not None

    def _abort(self) -> None:
        for undo in reversed(self.journal or []):
            undo()
        for key in self.written:
            if self.mongo.owners.get(key) is self:
                del self.mongo.owners[key]
        self.journal = None
        self.written = set()
        if self.ended is not None:
            self.ended.set()

    def _commit(self) -> None:
        self.mongo.commit_seq += 1
        for key in self.written:
            self.mongo.last_commit[key] = self.mongo.commit_seq
            if self.mongo.owners.get(key) is self:
                del self.mongo.owners[key]
        self.journal = None
        self.written = set()
        self.mongo.events.append(("mongo", "txn", "commit"))
        if self.ended is not None:
            self.ended.set()

    async def _server_end(self, decide: Any) -> None:
        """The client gave up during the commit; the server ends the transaction when ``decide`` answers."""
        verdict = await decide()
        if verdict == "commit":
            self._commit()
        else:
            self._abort()
            self.mongo.events.append(("mongo", "txn", "abort"))

    async def with_transaction(self, coro: Any, *_a: Any, max_commit_time_ms: int | None = None, **_k: Any) -> Any:
        self.mongo.transactions.append({"max_commit_time_ms": max_commit_time_ms})
        for _attempt in range(10_000):
            self.mongo.events.append(("mongo", "txn", "start"))
            self.journal = []
            self.written = set()
            self.start_seq = self.mongo.commit_seq
            self.ended = asyncio.Event()
            committing = False
            try:
                result = await coro(self)
                committing = True
                await self.mongo._delay("commit")
                if self.mongo.fail.get("commit") is not None:
                    raise self.mongo.fail["commit"]
            except BaseException as exc:
                if committing and isinstance(exc, asyncio.CancelledError) and self.mongo.server_holds is not None:
                    self.mongo.server_tasks.append(asyncio.ensure_future(self._server_end(self.mongo.server_holds)))
                    raise
                self._abort()
                self.mongo.events.append(("mongo", "txn", "abort"))
                if isinstance(exc, OperationFailure) and exc.has_error_label("TransientTransactionError"):
                    self.mongo.retries += 1
                    await asyncio.sleep(0)
                    continue
                raise
            self._commit()
            await self.mongo._delay("after_commit")
            return result
        raise AssertionError("FakeMongo: transaction retried 10,000 times")


class _FakeDatabase:
    def __init__(self, client: "FakeMongo") -> None:
        self.client = client


class FakeCollection:
    def __init__(self, mongo: "FakeMongo", name: str, unique: tuple[str, ...] | None = None) -> None:
        self.mongo = mongo
        self.name = name
        self.unique = unique
        self.docs: dict[Any, dict[str, Any]] = {}
        self.database = _FakeDatabase(mongo)
        self.reads = 0
        self.indexes: list[tuple[Any, dict[str, Any]]] = []

    # --- plumbing ---

    async def _before(self, op: str) -> None:
        await asyncio.sleep(0)  # two writes started together interleave, as two requests do
        if op in ("find", "find_one", "distinct"):
            self.reads += 1
        await self.mongo._delay((self.name, op))
        hook = self.mongo.hooks.get((self.name, op))
        if hook is not None:
            hook()
        err = self.mongo.fail.get((self.name, op)) or self.mongo.fail.get(op)
        if err is not None:
            raise err

    def _write(self, op: str, session: Any, key: Any, new: dict[str, Any] | None, *, fence: bool = False) -> None:
        """Apply ``new`` at ``key`` (None deletes); journal it when inside a transaction."""
        in_txn = isinstance(session, FakeSession) and session.in_transaction
        ref = (self.name, key)
        if in_txn and self.mongo.model_conflicts:
            owner = self.mongo.owners.get(ref)
            if (owner is not None and owner is not session) or self.mongo.last_commit.get(ref, 0) > session.start_seq:
                raise write_conflict()
        old = self.docs.get(key, _MISSING)
        if new is not None and self.unique:
            mine = tuple(_get(new, f) for f in self.unique)
            if _get(new, "target.kind") is not _MISSING:
                for other_key, other in self.docs.items():
                    if other_key != key and _get(other, "target.kind") is not _MISSING:
                        if tuple(_get(other, f) for f in self.unique) == mine:
                            raise DuplicateKeyError(f"E11000 duplicate key error collection: {self.name}")
        if in_txn:

            def undo(key: Any = key, old: Any = old) -> None:
                if old is _MISSING:
                    self.docs.pop(key, None)
                else:
                    self.docs[key] = old

            session.journal.append(undo)
            session.written.add(ref)
            self.mongo.owners[ref] = session
        elif not fence:
            self.mongo.outside_writes.append((self.name, op))
        else:
            self.mongo.last_commit[ref] = self.mongo.commit_seq = self.mongo.commit_seq + 1
        if new is None:
            self.docs.pop(key, None)
        else:
            self.docs[key] = new
        self.mongo.events.append(("mongo", self.name, op))

    # --- the Motor surface the routes use ---

    def with_options(self, *, write_concern: Any = None, **_k: Any) -> "_FenceView":
        return _FenceView(self, write_concern)

    def find(self, query: dict[str, Any] | None = None, *_a: Any, **_k: Any) -> FakeCursor:
        return FakeCursor(self, dict(query or {}))

    async def find_one(self, query: dict[str, Any], *_a: Any, session: Any = None, **_k: Any) -> dict[str, Any] | None:
        await self._before("find_one")
        for doc in self.docs.values():
            if _matches(doc, query):
                return copy.deepcopy(doc)
        return None

    async def distinct(self, key: str, query: dict[str, Any] | None = None, *, session: Any = None) -> list[Any]:
        await self._before("distinct")
        out: list[Any] = []
        for doc in self.docs.values():
            if _matches(doc, query or {}):
                val = _get(doc, key)
                if val is not _MISSING and val not in out:
                    out.append(val)
        return out

    async def insert_one(self, doc: dict[str, Any], *, session: Any = None, **_k: Any) -> _Result:
        await self._before("insert_one")
        return self._insert(doc, session)

    def _insert(self, doc: dict[str, Any], session: Any, *, fence: bool = False) -> _Result:
        row = copy.deepcopy(doc)
        if row["_id"] in self.docs:
            raise DuplicateKeyError(f"E11000 duplicate key error collection: {self.name} _id")
        owner = self.mongo.owners.get((self.name, row["_id"]))
        if owner is not None and owner is not session:  # another open transaction inserted it
            if fence:
                raise AssertionError("FakeMongo: the fence ran while the transaction was still open")
            raise write_conflict()
        self._write("insert_one", session, row["_id"], row, fence=fence)
        return _Result(inserted_id=row["_id"])

    async def find_one_and_update(
        self,
        filt: dict[str, Any],
        update: dict[str, Any] | list[dict[str, Any]],
        *,
        upsert: bool = False,
        return_document: Any = ReturnDocument.BEFORE,
        session: Any = None,
        **_k: Any,
    ) -> dict[str, Any] | None:
        await self._before("find_one_and_update")
        key = next((k for k, d in self.docs.items() if _matches(d, filt)), _MISSING)
        if key is _MISSING:
            if not upsert:
                return None
            before = None
            new: dict[str, Any] = {k: v for k, v in filt.items() if not isinstance(v, dict)}
            key = new["_id"]
        else:
            before = copy.deepcopy(self.docs[key])
            new = copy.deepcopy(self.docs[key])
        if isinstance(update, list):
            new = _pipeline(update, new)
        else:
            for field, val in (update.get("$set") or {}).items():
                new[field] = copy.deepcopy(val)
            for field, val in (update.get("$inc") or {}).items():
                new[field] = int(new.get(field) or 0) + int(val)
        self._write("find_one_and_update", session, key, new)
        return copy.deepcopy(new) if return_document == ReturnDocument.AFTER else before

    async def update_one(self, filt: dict[str, Any], update: dict[str, Any], *, session: Any = None, **_k: Any) -> _Result:
        await self._before("update_one")
        key = next((k for k, d in self.docs.items() if _matches(d, filt)), _MISSING)
        if key is _MISSING:
            return _Result(matched_count=0, modified_count=0)
        new = copy.deepcopy(self.docs[key])
        for field, val in (update.get("$set") or {}).items():
            new[field] = copy.deepcopy(val)
        self._write("update_one", session, key, new)
        return _Result(matched_count=1, modified_count=1)

    async def delete_one(self, filt: dict[str, Any], *, session: Any = None, **_k: Any) -> _Result:
        await self._before("delete_one")
        key = next((k for k, d in self.docs.items() if _matches(d, filt)), _MISSING)
        if key is _MISSING:
            return _Result(deleted_count=0)
        self._write("delete_one", session, key, None)
        return _Result(deleted_count=1)

    async def create_index(self, keys: Any, **kw: Any) -> str:
        self.indexes.append((keys, kw))
        return str(kw.get("name") or keys)


class _FenceView:
    """``coll.with_options(write_concern=...)``: the fence's marker insert, recorded with its write concern."""

    def __init__(self, coll: FakeCollection, write_concern: Any) -> None:
        self._coll = coll
        self.write_concern = write_concern

    async def insert_one(self, doc: dict[str, Any], *, session: Any = None, **_k: Any) -> _Result:
        mongo = self._coll.mongo
        await asyncio.sleep(0)
        await mongo._delay((self._coll.name, "fence"))
        in_txn = isinstance(session, FakeSession) and session.in_transaction
        mongo.fence_writes.append(
            {
                "doc": copy.deepcopy(doc),
                "write_concern": getattr(self.write_concern, "document", self.write_concern),
                "session": session is not None,
                "in_transaction": in_txn,
            }
        )
        err = mongo.fail.get((self._coll.name, "fence"))
        if err is not None:
            raise err
        owner = mongo.owners.get((self._coll.name, doc.get("_id")))
        if owner is not None and owner is not session and owner.in_transaction and owner.ended is not None:
            await owner.ended.wait()  # as Mongo: wait for that transaction to end (the caller's bound applies)
        return self._coll._insert(doc, session, fence=True)


class FakeMongo:
    """The client: sessions, the collections, failure injection and the shared event log."""

    def __init__(self, events: list[tuple[str, ...]] | None = None) -> None:
        self.events: list[tuple[str, ...]] = events if events is not None else []
        self.fail: dict[Any, BaseException] = {}
        self.hooks: dict[tuple[str, str], Callable[[], None]] = {}
        self.delays: dict[Any, float] = {}
        self.outside_writes: list[tuple[str, str]] = []
        self.fence_writes: list[dict[str, Any]] = []
        self.transactions: list[dict[str, Any]] = []
        self.sessions = 0
        self.retries = 0
        self.model_conflicts = True
        self.commit_seq = 0
        self.last_commit: dict[tuple[str, Any], int] = {}
        self.owners: dict[tuple[str, Any], FakeSession] = {}
        self.server_holds: Any = None
        self.server_tasks: list[asyncio.Future] = []
        self.rules = FakeCollection(self, "identity_rules", unique=UNIQUE_FIELDS)
        self.revs = FakeCollection(self, "identity_rules_rev")
        self.writes = FakeCollection(self, "identity_rule_writes")
        self.exceptions = FakeCollection(self, "identity_rule_exceptions")

    async def _delay(self, key: Any) -> None:
        seconds = self.delays.get(key)
        if seconds:
            await asyncio.sleep(seconds)

    async def start_session(self, *_a: Any, **_k: Any) -> FakeSession:
        err = self.fail.get("start_session")
        if err is not None:
            raise err
        self.sessions += 1
        return FakeSession(self)

    def rev(self, tenant: str = "global") -> int:
        return int((self.revs.docs.get(tenant) or {}).get("rev") or 0)

    def receipts(self) -> list[dict[str, Any]]:
        return [d for d in self.writes.docs.values() if not d.get("abandoned")]


class TrailSpy:
    """Stands in for ``admin_audit_chain.record_admin_change``: the guard's own logic stays real."""

    def __init__(self, events: list[tuple[str, ...]]) -> None:
        self.events = events
        self.rows: list[dict[str, Any]] = []
        self.down = False

    async def record(self, _request: Any, *, user_id: str, tenant_id: str, action: str, details: dict[str, Any]):
        if self.down:
            raise RuntimeError("admin trail down (test)")
        self.events.append(("trail", action, str(details.get("state"))))
        self.rows.append({"user_id": user_id, "tenant_id": tenant_id, "action": action, "details": copy.deepcopy(details)})
        return {"seq": len(self.rows)}

    def states(self, action: str | None = None) -> list[str]:
        return [r["details"]["state"] for r in self.rows if action is None or r["action"] == action]
