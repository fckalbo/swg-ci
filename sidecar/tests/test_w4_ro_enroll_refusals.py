"""W4-RO: bounded refused-enrolment records (D19 / frame P10).

A flood must not grow storage without bound; control characters must not land in
storage as-is; the raw enrolment code and its hash must never be stored; a write
failure of the refusal row must not change the enrol HTTP answer.
"""

from __future__ import annotations

import hashlib
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException

from sidecar.app.pilot import routes as pilot_routes
from sidecar.app.pilot import store as pilot_store
from sidecar.app.util.timezone import utc_now


REASON_CLASSES = frozenset(
    {
        "bad_code",
        "expired_code",
        "revoked_code",
        "used_up_code",
        "no_seats",
        "rate_limited",
        "licence",
        "store_down",
    }
)


class _FakeResult:
    def __init__(self, *, modified_count: int = 0, deleted_count: int = 0, matched_count: int = 0) -> None:
        self.modified_count = modified_count
        self.deleted_count = deleted_count
        self.matched_count = matched_count


class _FakeCursor:
    def __init__(self, rows: list[dict]) -> None:
        self._rows = [dict(r) for r in rows]

    def sort(self, *_args, **_kwargs):
        return self

    def skip(self, n: int):
        self._rows = self._rows[n:]
        return self

    def limit(self, n: int):
        self._rows = self._rows[:n]
        return self

    def __aiter__(self):
        async def _gen():
            for row in self._rows:
                yield dict(row)

        return _gen()


class _FakeColl:
    def __init__(self, docs: list[dict] | None = None) -> None:
        self.docs = [dict(d) for d in (docs or [])]

    def _match(self, doc: dict, query: dict) -> bool:
        if "$and" in query:
            extras = {k: v for k, v in query.items() if k != "$and"}
            if extras and not self._match(doc, extras):
                return False
            return all(self._match(doc, branch) for branch in query["$and"])
        if "$or" in query:
            extras = {k: v for k, v in query.items() if k != "$or"}
            if extras and not self._match(doc, extras):
                return False
            return any(self._match(doc, branch) for branch in query["$or"])
        for key, expected in query.items():
            actual = doc.get(key)
            if isinstance(expected, dict):
                if "$exists" in expected:
                    exists = key in doc
                    if bool(expected["$exists"]) != exists:
                        return False
                    if len(expected) == 1:
                        continue
                if "$in" in expected and actual not in expected["$in"]:
                    return False
                if "$gte" in expected and not (actual is not None and actual >= expected["$gte"]):
                    return False
                if "$lt" in expected and not (actual is not None and actual < expected["$lt"]):
                    return False
                if "$lte" in expected and not (actual is not None and actual <= expected["$lte"]):
                    return False
                # Only operator keys were handled above.
                if any(k.startswith("$") for k in expected):
                    continue
            elif actual != expected:
                return False
        return True

    def find(self, query: dict):
        return _FakeCursor([d for d in self.docs if self._match(d, query)])

    async def find_one(self, query: dict):
        for doc in self.docs:
            if self._match(doc, query):
                return dict(doc)
        return None

    async def find_one_and_update(self, query: dict, update: dict, **_kwargs):
        for doc in self.docs:
            if self._match(doc, query):
                if "$inc" in update:
                    for k, v in update["$inc"].items():
                        doc[k] = int(doc.get(k) or 0) + int(v)
                if "$set" in update:
                    doc.update(update["$set"])
                if "$setOnInsert" in update:
                    for k, v in update["$setOnInsert"].items():
                        doc.setdefault(k, v)
                return dict(doc)
        return None

    async def update_one(self, query: dict, update: dict, upsert: bool = False):
        for doc in self.docs:
            if self._match(doc, query):
                if "$inc" in update:
                    for k, v in update["$inc"].items():
                        doc[k] = int(doc.get(k) or 0) + int(v)
                if "$set" in update:
                    doc.update(update["$set"])
                return _FakeResult(modified_count=1, matched_count=1)
        if upsert:
            doc = dict(query)
            if "$setOnInsert" in update:
                doc.update(update["$setOnInsert"])
            if "$set" in update:
                doc.update(update["$set"])
            if "$inc" in update:
                for k, v in update["$inc"].items():
                    doc[k] = int(doc.get(k) or 0) + int(v)
            self.docs.append(doc)
            return _FakeResult(modified_count=1, matched_count=0)
        return _FakeResult(modified_count=0, matched_count=0)

    async def insert_one(self, doc: dict):
        self.docs.append(dict(doc))
        return SimpleNamespace(inserted_id="x")

    async def delete_many(self, query: dict):
        before = len(self.docs)
        self.docs = [d for d in self.docs if not self._match(d, query)]
        return _FakeResult(deleted_count=before - len(self.docs))

    async def count_documents(self, query: dict):
        return sum(1 for d in self.docs if self._match(d, query))


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.strip().encode("utf-8")).hexdigest()


@pytest.fixture
def refusal_coll(monkeypatch: pytest.MonkeyPatch) -> _FakeColl:
    coll = _FakeColl()
    monkeypatch.setattr(pilot_store, "_refusals_coll", lambda: coll, raising=False)
    return coll


@pytest.mark.asyncio
async def test_flood_of_bad_guesses_stays_within_row_cap(refusal_coll: _FakeColl) -> None:
    """10_000 bad guesses must leave a bounded number of refusal rows for the tenant."""
    assert hasattr(pilot_store, "record_enroll_refusal")
    assert hasattr(pilot_store, "ENROLL_REFUSAL_ROW_CAP")
    cap = int(pilot_store.ENROLL_REFUSAL_ROW_CAP)
    assert 0 < cap <= 10_000
    raw = "wrong-code-AAAAAAAA"
    for i in range(10_000):
        await pilot_store.record_enroll_refusal(
            tenant_id="global",
            reason="bad_code",
            hostname=f"pc-{i}.corp.example",
            source_ip=f"10.213.{(i // 250) % 250}.{i % 250}",
            raw_code=raw,
        )
    n = await refusal_coll.count_documents({"tenant_id": "global"})
    assert n <= cap
    blob = repr(refusal_coll.docs)
    assert raw not in blob
    assert _hash(raw) not in blob


@pytest.mark.asyncio
async def test_rate_limited_refusals_aggregate_per_ip_per_hour(refusal_coll: _FakeColl) -> None:
    for _ in range(50):
        await pilot_store.record_enroll_refusal(
            tenant_id="global",
            reason="rate_limited",
            hostname="flood-pc",
            source_ip="10.213.9.9",
            raw_code=None,
        )
    rows = [d for d in refusal_coll.docs if d.get("reason") == "rate_limited"]
    assert len(rows) == 1
    assert int(rows[0].get("count") or 0) == 50
    assert rows[0].get("source_ip") == "10.213.9.9"


@pytest.mark.asyncio
async def test_control_characters_stripped_from_stored_hostname(refusal_coll: _FakeColl) -> None:
    await pilot_store.record_enroll_refusal(
        tenant_id="global",
        reason="bad_code",
        hostname="evil\nCRITICAL forged=1\r\x1b[31mpc01.corp",
        source_ip="10.213.1.2",
        raw_code="secret-code-XYZ",
    )
    assert len(refusal_coll.docs) == 1
    stored = refusal_coll.docs[0]["hostname"]
    assert "\n" not in stored and "\r" not in stored and "\x1b" not in stored
    assert "[" not in stored  # escape residue / brackets from CSI
    assert stored == stored.lower()
    assert "secret-code-XYZ" not in repr(refusal_coll.docs)
    assert _hash("secret-code-XYZ") not in repr(refusal_coll.docs)


@pytest.mark.asyncio
async def test_code_id_only_when_code_matched(refusal_coll: _FakeColl, monkeypatch: pytest.MonkeyPatch) -> None:
    now = utc_now()
    codes = _FakeColl(
        [
            {
                "code_id": "c-expired",
                "code_hash": _hash("expired-code-99"),
                "tenant_id": "global",
                "revoked": False,
                "uses": 0,
                "max_uses": 5,
                "expires_at": now - timedelta(hours=1),
            },
            {
                "code_id": "c-revoked",
                "code_hash": _hash("revoked-code-99"),
                "tenant_id": "global",
                "revoked": True,
                "uses": 0,
                "max_uses": 5,
                "expires_at": now + timedelta(hours=1),
            },
            {
                "code_id": "c-used",
                "code_hash": _hash("used-up-code-99"),
                "tenant_id": "global",
                "revoked": False,
                "uses": 3,
                "max_uses": 3,
                "expires_at": now + timedelta(hours=1),
            },
        ]
    )
    monkeypatch.setattr(pilot_store, "_codes_coll", lambda: codes)

    await pilot_store.record_enroll_refusal(
        tenant_id="global",
        reason=None,
        hostname="pc-a",
        source_ip="10.213.1.3",
        raw_code="totally-unknown",
    )
    await pilot_store.record_enroll_refusal(
        tenant_id="global",
        reason=None,
        hostname="pc-b",
        source_ip="10.213.1.4",
        raw_code="expired-code-99",
    )
    await pilot_store.record_enroll_refusal(
        tenant_id="global",
        reason=None,
        hostname="pc-c",
        source_ip="10.213.1.5",
        raw_code="revoked-code-99",
    )
    await pilot_store.record_enroll_refusal(
        tenant_id="global",
        reason=None,
        hostname="pc-d",
        source_ip="10.213.1.6",
        raw_code="used-up-code-99",
    )

    by_host = {d["hostname"]: d for d in refusal_coll.docs}
    assert by_host["pc-a"]["reason"] == "bad_code"
    assert "code_id" not in by_host["pc-a"] or by_host["pc-a"].get("code_id") in (None, "")
    assert by_host["pc-b"]["reason"] == "expired_code"
    assert by_host["pc-b"]["code_id"] == "c-expired"
    assert by_host["pc-c"]["reason"] == "revoked_code"
    assert by_host["pc-c"]["code_id"] == "c-revoked"
    assert by_host["pc-d"]["reason"] == "used_up_code"
    assert by_host["pc-d"]["code_id"] == "c-used"
    for d in refusal_coll.docs:
        assert d["reason"] in REASON_CLASSES
        assert "code_hash" not in d
        assert "code" not in d
        assert "raw_code" not in d


@pytest.mark.asyncio
async def test_refusal_write_failure_does_not_change_enroll_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    """Store down on the refusal write must still yield the same 400 for a bad code."""
    monkeypatch.setattr(pilot_routes, "enforce_pilot_license", AsyncMock())
    monkeypatch.setattr(pilot_routes.store, "enforce_enroll_rate_limit", AsyncMock())
    monkeypatch.setattr(
        pilot_routes.store,
        "assert_enrollment_code_usable",
        AsyncMock(side_effect=ValueError("invalid or expired enrollment code")),
    )
    monkeypatch.setattr(
        pilot_routes.store,
        "record_enroll_refusal",
        AsyncMock(side_effect=RuntimeError("mongo refused write")),
    )
    req = MagicMock()
    req.client = SimpleNamespace(host="10.213.0.50")
    req.headers = {}
    with pytest.raises(HTTPException) as exc:
        await pilot_routes.pilot_enroll(
            req,
            pilot_routes.EnrollBody(code="badcode99", hostname="pc-fail", os="windows"),
        )
    assert exc.value.status_code == 400
    assert exc.value.detail == "invalid or expired enrollment code"


@pytest.mark.asyncio
async def test_rate_limit_and_licence_refusals_are_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    recorded: list[dict] = []

    async def _capture(**kwargs):
        recorded.append(dict(kwargs))

    monkeypatch.setattr(pilot_routes.store, "record_enroll_refusal", _capture)
    monkeypatch.setattr(
        pilot_routes,
        "enforce_pilot_license",
        AsyncMock(side_effect=HTTPException(status_code=402, detail={"code": "EXPIRED"})),
    )
    req = MagicMock()
    req.client = SimpleNamespace(host="10.213.0.51")
    req.headers = {}
    with pytest.raises(HTTPException) as lic:
        await pilot_routes.pilot_enroll(
            req,
            pilot_routes.EnrollBody(code="validcode12", hostname="pc-lic", os="windows"),
        )
    assert lic.value.status_code == 402
    assert recorded and recorded[-1]["reason"] == "licence"

    recorded.clear()
    monkeypatch.setattr(pilot_routes, "enforce_pilot_license", AsyncMock())
    monkeypatch.setattr(
        pilot_routes.store,
        "enforce_enroll_rate_limit",
        AsyncMock(side_effect=PermissionError("enrollment rate limit exceeded")),
    )
    with pytest.raises(HTTPException) as rl:
        await pilot_routes.pilot_enroll(
            req,
            pilot_routes.EnrollBody(code="validcode12", hostname="pc-rl", os="windows"),
        )
    assert rl.value.status_code == 429
    assert recorded and recorded[-1]["reason"] == "rate_limited"


@pytest.mark.asyncio
async def test_expired_refusal_not_returned_by_latest_reader(refusal_coll: _FakeColl) -> None:
    """P2: readers must ignore rows past TTL even if prune-on-write has not run."""
    now = utc_now()
    refusal_coll.docs.extend(
        [
            {
                "tenant_id": "global",
                "hostname": "stale-pc",
                "reason": "bad_code",
                "ts": now - timedelta(days=40),
                "expires_at": now - timedelta(days=10),
                "source_ip": "10.213.1.1",
            },
            {
                "tenant_id": "global",
                "hostname": "fresh-pc",
                "reason": "expired_code",
                "ts": now - timedelta(hours=1),
                "expires_at": now + timedelta(days=20),
                "source_ip": "10.213.1.2",
            },
        ]
    )
    latest = await pilot_store.latest_refusals_by_hostname(tenant_id="global")
    assert "stale-pc" not in latest, "expired refusal must not surface as refused"
    assert "fresh-pc" in latest
    assert latest["fresh-pc"]["reason"] == "expired_code"


@pytest.mark.asyncio
async def test_concurrent_rate_limited_upserts_one_row(monkeypatch: pytest.MonkeyPatch) -> None:
    """P3: unique key + upsert retry — concurrent rate_limited writes stay one row."""
    import asyncio

    from pymongo.errors import DuplicateKeyError

    class _RacingUniqueColl(_FakeColl):
        _UNIQUE = ("tenant_id", "reason", "source_ip", "window_start")

        def _unique_tuple(self, doc: dict) -> tuple:
            return tuple(doc.get(k) for k in self._UNIQUE)

        async def update_one(self, query: dict, update: dict, upsert: bool = False):
            for doc in self.docs:
                if self._match(doc, query):
                    if "$inc" in update:
                        for k, v in update["$inc"].items():
                            doc[k] = int(doc.get(k) or 0) + int(v)
                    if "$set" in update:
                        doc.update(update["$set"])
                    return _FakeResult(modified_count=1, matched_count=1)
            if upsert:
                # Yield after the miss so concurrent upserts all decide to insert
                # (Mongo unique index then raises DuplicateKeyError for losers).
                await asyncio.sleep(0)
                doc = dict(query)
                if "$setOnInsert" in update:
                    doc.update(update["$setOnInsert"])
                if "$set" in update:
                    doc.update(update["$set"])
                if "$inc" in update:
                    for k, v in update["$inc"].items():
                        doc[k] = int(doc.get(k) or 0) + int(v)
                key = self._unique_tuple(doc)
                if any(self._unique_tuple(existing) == key for existing in self.docs):
                    raise DuplicateKeyError("E11000 duplicate key")
                self.docs.append(doc)
                return _FakeResult(modified_count=1, matched_count=0)
            return _FakeResult(modified_count=0, matched_count=0)

    coll = _RacingUniqueColl()
    monkeypatch.setattr(pilot_store, "_refusals_coll", lambda: coll, raising=False)
    await asyncio.gather(
        *(
            pilot_store.record_enroll_refusal(
                tenant_id="global",
                reason="rate_limited",
                hostname="flood-pc",
                source_ip="10.213.9.9",
                raw_code=None,
            )
            for _ in range(20)
        )
    )
    rows = [d for d in coll.docs if d.get("reason") == "rate_limited"]
    assert len(rows) == 1
    assert int(rows[0].get("count") or 0) == 20
