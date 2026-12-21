"""W6F LABA-12 round 3: the licence clock survives a Redis flush and a restart while Redis is down.

Security review (reports/w6f-laba-clock-review-cursor.md) and the CTO's round 3:

- P2: deleting ``swg:license:clock:*`` (a Redis flush) restarted the licence clock from the wall
  clock, so an expired licence came back once the clock was set back;
- P2: a sidecar restart while Redis could not be read, or a worker that never saw the mark, judged
  the licence on the wall clock.

The high-water mark now has three copies: Redis, a file next to the licence token (0600, written
atomically and synced, owner and mode checked on read) and MongoDB. The licence clock is the highest
of the wall clock and every copy that answers. When a licence is on the box and no copy can be read,
the licence "cannot be verified right now": it fails closed, never on the wall clock. A box with no
licence yet is not affected.

Same simulated appliance as ``test_w6f_laba12_licence_clock`` (its ``box`` fixture): the test owns the
wall clock, real (monotonic) time and the boot id.
"""

from __future__ import annotations

import asyncio
import itertools
import json
import os
import stat
import time as real_time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from sidecar.app import database as database_mod
from sidecar.app.licensing import clock_guard, store
from sidecar.app.licensing.manager import LicenseManager
from sidecar.app.licensing.schema import Feature, LicenseStatus
from sidecar.tests.test_w6f_laba12_licence_clock import (  # noqa: F401  (box is a fixture)
    DAY,
    REAL,
    _Flaky,
    box,
)

HIGHWATER = "swg:license:clock:highwater"
TOKEN_KEY = "swg:license:active:token"
CANNOT_VERIFY = "cannot be verified right now"


class _MongoClock:
    """MongoDB's ``swg.licence_clock`` collection: answers, is ``down``, or ``hangs``."""

    def __init__(self) -> None:
        self.docs: dict[str, dict[str, Any]] = {}
        self.down = False
        self.hangs = False

    async def _gate(self) -> None:
        if self.hangs:
            await asyncio.sleep(3600)
        if self.down:
            raise ConnectionError("No servers found yet (mongo-rs)")

    async def find_one(self, flt: dict[str, Any], *_a: Any, **_k: Any) -> dict[str, Any] | None:
        await self._gate()
        doc = self.docs.get(flt.get("_id"))
        return dict(doc) if doc is not None else None

    async def update_one(self, flt: dict[str, Any], update: dict[str, Any], upsert: bool = False) -> Any:
        await self._gate()
        doc = self.docs.get(flt["_id"])
        if doc is None:
            if not upsert:
                return SimpleNamespace(modified_count=0)
            doc = self.docs[flt["_id"]] = {"_id": flt["_id"]}
        for k, v in update.get("$set", {}).items():
            doc[k] = v
        for k, v in update.get("$max", {}).items():
            doc[k] = max(doc.get(k, v), v)
        return SimpleNamespace(modified_count=1)

    def mark(self) -> int:
        return max((int(v) for d in self.docs.values() for k, v in d.items() if k != "_id"), default=0)


@pytest.fixture
def copies(box, monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """The three copies of the licence clock: Redis (one client object that can go down), the
    licence folder next to the token, and MongoDB."""
    redis = _Flaky(box.redis.data)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    mongo = _MongoClock()
    monkeypatch.setattr(database_mod, "mongo_client", {"swg": {"licence_clock": mongo}})
    # A database that does not answer must not hold up the licence check for long.
    monkeypatch.setattr(clock_guard, "MONGO_TIMEOUT_SECONDS", 0.2, raising=False)
    folder = tmp_path / "license"
    return SimpleNamespace(redis=redis, mongo=mongo, folder=folder, file=folder / "licence-clock.json")


def _file_mark(copies: SimpleNamespace) -> int:
    return int(json.loads(copies.file.read_text(encoding="utf-8"))["highwater"])


def _redis_mark(copies: SimpleNamespace) -> int:
    return int(copies.redis.data.get(HIGHWATER, "0") or 0)


def _restart(monkeypatch: pytest.MonkeyPatch) -> None:
    """The sidecar restarts: nothing it remembered survives."""
    monkeypatch.setattr(clock_guard, "_seen", None, raising=False)
    store._invalidate_cache()


def _redis_down(copies: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    """Redis stops answering; the sidecar's Redis breaker is open (as after a few failed calls)."""
    from sidecar.circuit_breaker import RedisCircuitBreaker, circuit_breaker

    copies.redis.down = True
    monkeypatch.setattr(circuit_breaker, "state", RedisCircuitBreaker.OPEN)
    monkeypatch.setattr(circuit_breaker, "open_until", real_time.monotonic() + 3600)


async def _ctx():
    return await store.resolve_license_context(force_refresh=True)


async def _expired_licence_running(box: SimpleNamespace, copies: SimpleNamespace) -> str:
    """An expired licence on a box that has been running at the true time for a few minutes."""
    token = box.install(issued_at=REAL - 400 * DAY, expires_at=REAL - 40 * DAY, grace_until=REAL - 10 * DAY)
    store._write_token_file(token)  # F-036: the token also lives in the licence folder
    assert (await _ctx()).status == LicenseStatus.EXPIRED
    for _ in range(5):  # the leader tick, once a minute
        box.clock.run(60)
        await clock_guard.advance_licence_clock()
    return token


# --- every copy holds the mark -------------------------------------------------------------------


@pytest.mark.asyncio
async def test_every_copy_holds_the_licence_clock_while_the_box_runs(box, copies) -> None:
    await _expired_licence_running(box, copies)
    clock = await clock_guard.advance_licence_clock()
    assert clock.licence_now == REAL + 300
    assert _redis_mark(copies) == REAL + 300
    assert _file_mark(copies) == REAL + 300
    assert copies.mongo.mark() == REAL + 300

    st = copies.file.stat()
    assert stat.S_ISREG(st.st_mode)
    assert stat.S_IMODE(st.st_mode) == 0o600
    assert st.st_uid == os.geteuid()
    # Written through a temporary file and renamed: nothing is left behind.
    assert sorted(p.name for p in copies.folder.iterdir()) == ["active.token", "licence-clock.json"]


@pytest.mark.asyncio
async def test_the_file_copy_is_synced_then_renamed_into_place(box, copies, monkeypatch) -> None:
    await _expired_licence_running(box, copies)
    events: list[str] = []
    real_fsync, real_replace = os.fsync, os.replace

    def _fsync(fd: int) -> None:
        events.append("fsync-dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "fsync-file")
        real_fsync(fd)

    def _replace(src: Any, dst: Any, *a: Any, **k: Any) -> None:
        if Path(dst) == copies.file:
            assert Path(src).parent == copies.folder and Path(src) != copies.file
            events.append("rename")
        real_replace(src, dst, *a, **k)

    monkeypatch.setattr(os, "fsync", _fsync)
    monkeypatch.setattr(os, "replace", _replace)
    box.clock.run(60)
    await clock_guard.advance_licence_clock()
    assert "rename" in events, events
    i = events.index("rename")
    assert "fsync-file" in events[:i], events  # the new content is on disk before it replaces the old
    assert "fsync-dir" in events[i + 1 :], events  # and the rename itself is on disk
    assert _file_mark(copies) == REAL + 360


@pytest.mark.parametrize("copy", ["redis", "file", "mongo"])
@pytest.mark.asyncio
async def test_the_licence_clock_is_the_highest_copy_that_answers(box, copies, monkeypatch, copy) -> None:
    await _expired_licence_running(box, copies)
    ahead = REAL + 300 + 3 * 3600  # another sidecar, or a box that ran 3 h longer, wrote this copy
    if copy == "redis":
        copies.redis.data[HIGHWATER] = str(ahead)
    elif copy == "file":
        copies.file.write_text(json.dumps({"highwater": ahead}), encoding="utf-8")
    else:
        copies.mongo.docs["highwater"] = {"_id": "highwater", "value": ahead}
    _restart(monkeypatch)
    clock = await clock_guard.advance_licence_clock()
    assert clock.licence_now == ahead, (copy, clock)
    # Every copy is brought up to it, and none goes down.
    assert _redis_mark(copies) == _file_mark(copies) == copies.mongo.mark() == ahead


# --- the matrix: Redis x file x MongoDB, after a restart with the clock set back -------------------

_REDIS = ("kept", "flushed", "down")
_FILE = ("kept", "missing", "untrusted")
_MONGO = ("kept", "missing", "down")


@pytest.mark.parametrize("redis_state,file_state,mongo_state", list(itertools.product(_REDIS, _FILE, _MONGO)))
@pytest.mark.asyncio
async def test_an_expired_licence_stays_expired_or_cannot_be_verified_never_valid(
    box, copies, monkeypatch, redis_state, file_state, mongo_state
) -> None:
    """The clock is set back 60 days (before the expiry date) and the box restarts. Whatever copies
    survive, the expired licence never comes back: it stays expired when any copy can be read, and
    when none can, it "cannot be verified right now" (fail closed), never judged on the wall clock."""
    await _expired_licence_running(box, copies)

    if redis_state == "flushed":
        copies.redis.data.clear()  # FLUSHALL: the token in Redis goes too (the licence file keeps it)
    elif redis_state == "down":
        _redis_down(copies, monkeypatch)
    if file_state == "missing":
        copies.file.unlink()
    elif file_state == "untrusted":
        os.chmod(copies.file, 0o644)  # not private any more: not trusted
    if mongo_state == "missing":
        copies.mongo.docs.clear()
    elif mongo_state == "down":
        copies.mongo.down = True

    box.clock.reboot(wall=REAL - 60 * DAY)
    _restart(monkeypatch)
    ctx = await _ctx()

    assert not ctx.is_valid, (redis_state, file_state, mongo_state, ctx.status, ctx.message)
    assert not ctx.has_feature(Feature.CATEGORY_BLOCKING)
    if "kept" in (redis_state, file_state, mongo_state):
        assert ctx.status == LicenseStatus.EXPIRED, (redis_state, file_state, mongo_state, ctx.message)
    else:
        assert ctx.status.value == "UNVERIFIED", (redis_state, file_state, mongo_state, ctx.status)
        assert CANNOT_VERIFY in ctx.message


@pytest.mark.asyncio
async def test_a_restart_while_redis_is_down_reads_the_file_and_the_database(box, copies, monkeypatch) -> None:
    """A valid licence: the restart while Redis is down does not cost it anything, and the time the
    clock was set back is not added to it."""
    box.install(expires_at=REAL + 3600, grace_until=REAL + 3600)  # one hour left, no grace
    store._write_token_file(box.redis.data[TOKEN_KEY])
    c = box.clock
    assert (await _ctx()).status == LicenseStatus.ACTIVE
    c.run(3000)
    await clock_guard.advance_licence_clock()  # 10 minutes left

    _redis_down(copies, monkeypatch)
    c.reboot(wall=REAL - DAY)
    _restart(monkeypatch)
    ctx = await _ctx()
    assert ctx.status == LicenseStatus.ACTIVE, ctx.message  # the 10 minutes still count
    assert ctx.licence_clock == REAL + 3000
    c.run(1200)
    ctx = await _ctx()
    assert ctx.status == LicenseStatus.EXPIRED, ctx.message


# --- no copy at all: fail closed, visibly ----------------------------------------------------------


async def _wipe_every_copy(copies: SimpleNamespace) -> None:
    for key in [k for k in copies.redis.data if k.startswith("swg:license:clock:")]:
        del copies.redis.data[key]
    copies.file.unlink()
    copies.mongo.docs.clear()


@pytest.mark.asyncio
async def test_with_no_copy_left_the_licence_cannot_be_verified_and_stays_so(box, copies, monkeypatch) -> None:
    await _expired_licence_running(box, copies)
    await _wipe_every_copy(copies)
    box.clock.reboot(wall=REAL - 60 * DAY)
    _restart(monkeypatch)

    ctx = await _ctx()
    assert ctx.status.value == "UNVERIFIED", ctx.status
    assert not ctx.is_valid and not ctx.has_feature(Feature.CATEGORY_BLOCKING)
    assert CANNOT_VERIFY in ctx.message

    # The leader tick keeps running: it must not start the licence clock again from the wall clock.
    for _ in range(10):
        box.clock.run(60)
        await clock_guard.advance_licence_clock()
    assert HIGHWATER not in copies.redis.data
    assert not copies.file.exists()
    assert copies.mongo.docs == {}
    ctx = await _ctx()
    assert ctx.status.value == "UNVERIFIED", ctx.status


@pytest.mark.asyncio
async def test_cannot_be_verified_is_said_in_plain_words_with_a_system_alert(box, copies, monkeypatch) -> None:
    from sidecar.app.licensing import routes as lic_routes
    from sidecar.app.licensing.entitlements import licence_plain_words
    from sidecar.app.notifications import dispatch, inbox, preferences

    await _expired_licence_running(box, copies)
    await _wipe_every_copy(copies)
    _restart(monkeypatch)
    ctx = await _ctx()
    assert licence_plain_words(ctx)["plain"] == "Licence cannot be verified right now"

    opened: dict[str, dict[str, Any]] = {}

    async def _upsert(key: str, **kw: Any) -> None:
        opened[key] = kw

    async def _resolve(_key: str) -> None:
        return None

    async def _util(_ctx: Any) -> dict[str, Any]:
        return {}

    monkeypatch.setattr(inbox, "upsert_firing", _upsert)
    monkeypatch.setattr(inbox, "resolve", _resolve)
    monkeypatch.setattr(lic_routes, "_build_utilization", _util)
    store._invalidate_cache()
    await inbox.sync_licence()

    row = opened.get("lic:licence.unverified")
    assert row is not None, sorted(opened)
    assert row["severity"] == "critical"
    assert "lic:licence.expired" not in opened and "lic:licence.invalid" not in opened
    assert preferences.category_for("licence.unverified", "critical") == "system"
    assert "system" in dispatch.CHAT_CATEGORIES
    title, todo = inbox.GUIDANCE["licence.unverified"]
    assert CANNOT_VERIFY in title.lower()
    words = f"{title} {todo}".lower()
    assert "tamper" not in words and "not valid" not in words and "wrong appliance" not in words
    assert "swg-admin license clock-reset" in todo


@pytest.mark.asyncio
async def test_a_fresh_box_with_no_licence_is_not_affected(box, copies, monkeypatch) -> None:
    ctx = await _ctx()
    assert ctx.status == LicenseStatus.MISSING
    # The leader tick on a box with no licence starts the licence clock.
    await clock_guard.advance_licence_clock()
    box.clock.run(60)
    clock = await clock_guard.advance_licence_clock()
    assert clock.licence_now == REAL + 60
    assert _redis_mark(copies) == _file_mark(copies) == copies.mongo.mark() == REAL + 60

    ctx = await LicenseManager(public_key_path=box.pub).activate(box.mint(), actor="superadmin")
    assert ctx.status == LicenseStatus.ACTIVE, ctx.message
    copies.redis.data.clear()  # Redis flushed after the activation
    _restart(monkeypatch)
    ctx = await _ctx()
    assert ctx.status == LicenseStatus.ACTIVE, ctx.message


@pytest.mark.asyncio
async def test_a_fresh_box_activating_its_first_licence_starts_the_clock(box, copies, monkeypatch) -> None:
    ctx = await LicenseManager(public_key_path=box.pub).activate(box.mint(), actor="superadmin")
    assert ctx.status == LicenseStatus.ACTIVE, ctx.message
    assert _redis_mark(copies) >= REAL and _file_mark(copies) >= REAL and copies.mongo.mark() >= REAL


@pytest.mark.asyncio
async def test_activation_cannot_start_a_wiped_licence_clock_again(box, copies, monkeypatch) -> None:
    """Every copy is gone and the clock is set back: pasting an expired licence again must not start
    the licence clock from the clock set back (the superadmin reset is the audited, announced path)."""
    token = await _expired_licence_running(box, copies)
    await _wipe_every_copy(copies)
    box.clock.reboot(wall=REAL - 60 * DAY)
    _restart(monkeypatch)

    again = box.mint(issued_at=REAL - 400 * DAY, expires_at=REAL - 40 * DAY, grace_until=REAL - 10 * DAY, jti="jti-again")
    ctx = await LicenseManager(public_key_path=box.pub).activate(again, actor="superadmin")
    assert not ctx.is_valid, ctx.status
    assert ctx.status.value == "UNVERIFIED", ctx.status
    assert copies.redis.data.get(TOKEN_KEY) == token  # the licence on the box is unchanged
    assert HIGHWATER not in copies.redis.data and not copies.file.exists() and copies.mongo.docs == {}


# --- the file copy is only trusted when it is private and well formed -------------------------------


@pytest.mark.parametrize("problem", ["mode", "owner", "corrupt", "symlink"])
@pytest.mark.asyncio
async def test_a_file_copy_that_is_not_private_or_well_formed_is_not_trusted(
    box, copies, monkeypatch, tmp_path, problem
) -> None:
    box.install()  # a valid licence, a year left
    assert (await _ctx()).status == LicenseStatus.ACTIVE
    copies.redis.data[HIGHWATER] = str(REAL)
    copies.mongo.docs.clear()
    far = REAL + 400 * DAY  # would end the licence at once if it were trusted
    copies.file.write_text(json.dumps({"highwater": far}), encoding="utf-8")
    os.chmod(copies.file, 0o600)
    if problem == "mode":
        os.chmod(copies.file, 0o664)
    elif problem == "owner":
        euid = os.geteuid()
        monkeypatch.setattr(os, "geteuid", lambda: euid + 1)
    elif problem == "corrupt":
        copies.file.write_text("{not json", encoding="utf-8")
    else:
        planted = tmp_path / "planted.json"
        planted.write_text(json.dumps({"highwater": far}), encoding="utf-8")
        os.chmod(planted, 0o600)
        copies.file.unlink()
        copies.file.symlink_to(planted)
    _restart(monkeypatch)
    clock = await clock_guard.advance_licence_clock()
    assert clock.licence_now == REAL, (problem, clock)
    ctx = await _ctx()
    assert ctx.status == LicenseStatus.ACTIVE, (problem, ctx.message)


# --- the database copy -----------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_database_that_hangs_does_not_hold_up_the_licence_check(box, copies, monkeypatch) -> None:
    """Guard: the database driver waits 30 s for a server by default; the licence check must not."""
    await _expired_licence_running(box, copies)
    copies.mongo.hangs = True
    _restart(monkeypatch)
    started = real_time.monotonic()
    clock = await asyncio.wait_for(clock_guard.advance_licence_clock(), timeout=10)
    assert real_time.monotonic() - started < 5
    assert clock.licence_now == REAL + 300  # Redis and the file still answer


# --- the superadmin reset lines up every copy -------------------------------------------------------


@pytest.mark.asyncio
async def test_a_reset_lines_up_every_copy_and_the_old_lead_does_not_come_back(box, copies, monkeypatch) -> None:
    box.install()
    c = box.clock
    await _ctx()
    c.step_wall(REAL + 1200)  # ran 20 min ahead
    await clock_guard.advance_licence_clock()
    assert copies.mongo.mark() == _file_mark(copies) == REAL + 1200
    c.step_wall(REAL)  # time sync corrects it
    assert (await clock_guard.clock_state())["rolled_back"] is True

    await clock_guard.reset_highwater(int(c.wall))
    assert _redis_mark(copies) == _file_mark(copies) == copies.mongo.mark() == REAL
    _restart(monkeypatch)
    c.run(600)
    clock = await clock_guard.advance_licence_clock()
    assert clock.licence_now == REAL + 600, clock
    assert (await clock_guard.clock_state())["rolled_back"] is False


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
@pytest.mark.asyncio
async def test_a_reset_that_cannot_rewrite_a_copy_is_refused(box, copies, monkeypatch) -> None:
    """A copy that keeps the old lead would bring it back (the highest copy wins): say so."""
    box.install()
    c = box.clock
    await _ctx()
    c.step_wall(REAL + 1200)
    await clock_guard.advance_licence_clock()
    c.step_wall(REAL)
    os.chmod(copies.folder, 0o500)  # the licence folder cannot be written any more
    try:
        with pytest.raises(RuntimeError):
            await clock_guard.reset_highwater(int(c.wall))
    finally:
        os.chmod(copies.folder, 0o700)
    _restart(monkeypatch)
    assert (await clock_guard.advance_licence_clock()).licence_now >= REAL + 1200
