"""The licence clock: licence dates are judged on a clock that never runs backwards (Phase 4 / X5, W6F LABA-12).

A licence must not be stretched by setting the appliance clock back, and a clock that time sync
(NTP) corrects must not switch licensed features off. The box cannot tell those two apart (both
are "the wall clock went back while real time kept going"), so it no longer tries to: licence
dates are judged on the *licence clock*, which

- never goes below the wall clock, nor below the highest licence-clock value seen
  (``swg:license:clock:highwater``, as before);
- keeps counting real seconds while this boot runs (``time.monotonic``, which a clock step does
  not move), from an anchor stored per boot id in ``swg:license:clock:anchors``.

So setting the clock back gains nothing, of any size, as often as you like, while the box runs
(the old high-water let through set-backs below ``SWG_LICENSE_CLOCK_SKEW_SECONDS``, default 300).
A clock corrected by time sync leaves the licence clock ahead of the wall clock by the size of the
correction: the licence is still valid, its end comes that much earlier, and the console shows a
separate notice until a superadmin lines the clocks up again (audited reset).

Round 2 (CTO ruling 2026-12-20):

- the background leader advances the licence clock about once a minute
  (``licence_clock_tick_task``), so an idle box (nobody browsing, no PC checking in) that is set
  back and rebooted gains at most one tick, not its idle time;
- it fails closed: when the licence clock cannot be stored, or the store cannot be read, the next
  reading in this process still starts from the highest value this process has seen.

Round 3 (security review P2, CTO ruling 2026-12-20): a Redis flush, or a restart while Redis cannot
be read, no longer starts the licence clock again from the wall clock.

- The highest licence clock has three copies, updated on every tick and every reading: Redis
  (``swg:license:clock:*``), a file next to the licence token (``licence-clock.json``: written to a
  private temporary file, synced, renamed, the folder synced; trusted only when it is a regular file
  of this user that nobody else can read or write) and MongoDB (``swg.licence_clock``, only ever
  raised with ``$max``, except by the superadmin reset). The licence clock is the highest of the
  wall clock and every copy that answers.
- When a licence is on the box and no copy can be read (and this process saw none), the licence
  clock is not known: ``verified`` is False and the licence "cannot be verified right now". It fails
  closed and writes nothing, so the wall clock never becomes the licence clock. A box with no
  licence yet starts its licence clock from the wall clock: there is nothing to protect.
- Root on the appliance can erase every copy; that limit is stated in
  ``docs/security/hardening-r1.1.md`` section 12.

Never raises. A powered-off box does not count time: the licence clock resumes from the highest
value stored.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import secrets
import stat
import time
from asyncio import to_thread, wait_for
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import config, database

logger = logging.getLogger(__name__)

HIGHWATER_KEY = "swg:license:clock:highwater"
#: ``{"<boot id>": [licence clock, monotonic seconds], ...}``: where each boot's licence clock stood.
ANCHORS_KEY = "swg:license:clock:anchors"
_MAX_ANCHORS = 8  # HA boxes sharing one Redis, plus a few past boots
_BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id"
#: How often the background leader advances the licence clock (round 2: "about every minute").
TICK_SECONDS = 60
#: Round 3: the copy in the licence folder (next to the licence token) and the MongoDB copy.
CLOCK_FILE_NAME = "licence-clock.json"
MONGO_DB = "swg"
MONGO_COLLECTION = "licence_clock"
_MONGO_ID = "highwater"
#: The MongoDB driver waits 30 s for a server by default; a licence check must not.
MONGO_TIMEOUT_SECONDS = 1.5
#: Round 4: after the database copy failed to answer, it is skipped (read as unreadable, no wait) this
#: long, so one request, and the requests behind it, wait for it once rather than on every read.
MONGO_RETRY_SECONDS = 30.0
UNVERIFIED_MESSAGE = (
    "The licence cannot be verified right now: no copy of the licence clock can be read (the licence "
    "store, the licence folder and the database), so the licence dates cannot be checked. Licensed "
    "features are off until one copy can be read again. Check System › Service status."
)
_file_warned = False  # log a licence folder that cannot be written once, not on every reading
_mongo_pause: tuple[Any, float] | None = None  # (database client, monotonic) the copy is skipped until

#: The highest licence clock this process has seen: (store client, licence clock, the monotonic
#: instant it stands for, whether the store holds it). Fail closed: while the store cannot be read,
#: or this process could not write what it saw, readings start from here. One process only; after
#: a restart the licence folder and MongoDB copies count (round 3).
_seen: tuple[object, int, float, bool] | None = None


def _monotonic() -> float:
    return time.monotonic()


def _boot_id() -> str | None:
    """The kernel boot id (shared by every container on this host); None when it cannot be read."""
    try:
        with open(_BOOT_ID_PATH, encoding="ascii") as fh:
            return fh.read().strip() or None
    except OSError:
        return None


def _skew() -> int:
    return int(getattr(config, "SWG_LICENSE_CLOCK_SKEW_SECONDS", 300) or 300)


def human_duration(seconds: int) -> str:
    """``95 s``, ``20 min``, ``6 h``, ``3 days``: for notices an IT admin reads."""
    s = max(0, int(seconds))
    if s < 120:
        return f"{s} s"
    if s < 2 * 3600:
        return f"{round(s / 60)} min"
    if s < 2 * 86400:
        return f"{round(s / 3600)} h"
    return f"{round(s / 86400)} days"


@dataclass(frozen=True)
class LicenceClock:
    now: int  # the wall clock
    licence_now: int  # the licence clock: what licence dates are judged against
    skew_seconds: int
    #: Round 3: False when a licence is on the box and no copy of the licence clock can be read. The
    #: licence must then not be judged at all (``licence_now`` is only the wall clock): fail closed.
    verified: bool = True

    @property
    def behind_seconds(self) -> int:
        """How far the wall clock is behind the licence clock."""
        return max(0, self.licence_now - self.now)

    @property
    def rolled_back(self) -> bool:
        return self.behind_seconds > self.skew_seconds

    def describe(self) -> str:
        return (
            f"Appliance clock is {human_duration(self.behind_seconds)} behind the licence clock: it was "
            "rolled back, or time sync corrected a clock that ran ahead. Licensed features stay on; "
            "licence dates count from the licence clock."
        )


def _parse_anchors(raw: object) -> dict[str, tuple[int, float]]:
    if raw is None or raw == "" or raw == b"":
        return {}
    try:
        data = json.loads(raw)  # type: ignore[arg-type]
        return {str(k): (int(v[0]), float(v[1])) for k, v in data.items()}
    except Exception:
        logger.warning("License clock anchors unreadable; ignoring them", exc_info=True)
        return {}


async def _read(client: object) -> tuple[int, dict[str, tuple[int, float]]] | None:
    try:
        raw_high = await client.get(HIGHWATER_KEY)  # type: ignore[attr-defined]
        high = int(raw_high) if raw_high is not None else 0
        anchors = _parse_anchors(await client.get(ANCHORS_KEY))  # type: ignore[attr-defined]
    except Exception:
        logger.warning("License clock read failed", exc_info=True)
        return None
    return high, anchors


def _file_path() -> Path | None:
    """``licence-clock.json`` next to the licence token (``SWG_LICENSE_ACTIVE_PATH``), or None."""
    try:
        from .store import _active_path

        return _active_path().parent / CLOCK_FILE_NAME
    except Exception:
        return None


def _file_read() -> tuple[int, str]:
    """The licence folder copy: (mark, state), state ``ok``, ``empty``, ``unreadable`` or ``off``.

    Trusted only when it is a regular file (no symlink) owned by this user that nobody else can read
    or write, holding well-formed JSON. Blocking: run it in a thread.
    """
    path = _file_path()
    if path is None:
        return 0, "off"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return 0, "empty"
    except OSError:
        logger.warning("Licence clock file %s cannot be opened; not used", path, exc_info=True)
        return 0, "unreadable"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            logger.warning("Licence clock file %s is not a private file of this user; not used", path)
            return 0, "unreadable"
        mark = int(json.loads(os.read(fd, 4096))["highwater"])
    except Exception:
        logger.warning("Licence clock file %s is not well formed; not used", path, exc_info=True)
        return 0, "unreadable"
    finally:
        os.close(fd)
    return (mark, "ok") if mark > 0 else (0, "empty")


def _file_write(value: int) -> bool:
    """Write the licence folder copy durably: a private temporary file in the same folder, synced,
    renamed over the copy, then the folder synced. Blocking: run it in a thread."""
    global _file_warned
    path = _file_path()
    if path is None:
        return False
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    try:
        path.parent.mkdir(mode=0o700, exist_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, json.dumps({"highwater": int(value)}).encode("ascii"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        if not _file_warned:
            _file_warned = True
            logger.warning("Could not write the licence clock file %s; the other copies still count", path, exc_info=True)
        return False
    _file_warned = False
    return True


def _mongo() -> Any:
    client = getattr(database, "mongo_client", None)
    if client is None:
        return None
    try:
        return client[MONGO_DB][MONGO_COLLECTION]
    except Exception:
        return None


async def _mongo_read(coll: Any) -> tuple[int, str]:
    """The MongoDB copy: (mark, state), state ``ok``, ``empty``, ``unreadable`` or ``off``."""
    global _mongo_pause
    if coll is None:
        return 0, "off"
    if _mongo_paused():
        return 0, "unreadable"
    try:
        doc = await wait_for(coll.find_one({"_id": _MONGO_ID}), MONGO_TIMEOUT_SECONDS)
        mark = int((doc or {}).get("value") or 0)
    except Exception:
        logger.warning("Licence clock database copy cannot be read", exc_info=True)
        _pause_mongo()
        return 0, "unreadable"
    _mongo_pause = None
    return (mark, "ok") if mark > 0 else (0, "empty")


async def _mongo_write(coll: Any, value: int, *, op: str = "$max") -> bool:
    """``$max``: the MongoDB copy never goes down. ``$set`` only for the superadmin reset."""
    if _mongo_paused():
        return False
    try:
        await wait_for(
            coll.update_one({"_id": _MONGO_ID}, {op: {"value": int(value)}}, upsert=True), MONGO_TIMEOUT_SECONDS
        )
    except Exception:
        logger.warning("Licence clock database copy not written", exc_info=True)
        _pause_mongo()
        return False
    return True


def _mongo_paused() -> bool:
    """Is the database copy skipped (it failed to answer a moment ago, same database client)?"""
    pause = _mongo_pause
    return pause is not None and pause[0] is getattr(database, "mongo_client", None) and _monotonic() < pause[1]


def _pause_mongo() -> None:
    global _mongo_pause
    _mongo_pause = (getattr(database, "mongo_client", None), _monotonic() + MONGO_RETRY_SECONDS)


@dataclass
class _Copies:
    """What every copy of the licence clock said."""

    redis: tuple[int, dict[str, tuple[int, float]]] | None  # None: no Redis client, or it did not answer
    redis_state: str
    file_mark: int
    file_state: str
    mongo: Any
    mongo_mark: int
    mongo_state: str

    @property
    def mark(self) -> int:
        """The highest licence clock any copy holds (0: none)."""
        return max(self.redis[0] if self.redis is not None else 0, self.file_mark, self.mongo_mark)

    @property
    def anchors(self) -> dict[str, tuple[int, float]]:
        return self.redis[1] if self.redis is not None else {}

    def states(self) -> dict[str, str]:
        return {"licence_store": self.redis_state, "licence_folder": self.file_state, "database": self.mongo_state}


async def _read_copies(client: object | None) -> _Copies:
    redis = await _read(client) if client is not None else None
    redis_state = "off" if client is None else "unreadable" if redis is None else "ok" if redis[0] else "empty"
    file_mark, file_state = await to_thread(_file_read)
    coll = _mongo()
    mongo_mark, mongo_state = await _mongo_read(coll)
    return _Copies(redis, redis_state, file_mark, file_state, coll, mongo_mark, mongo_state)


async def _paid_licence_on_box(wall: int) -> bool:
    """Round 5: is a licence with a paid term on this box? A free pack (Community / Lite) has no term
    to stretch, so with no copy of the licence clock it starts the clock like a box with no licence.
    The stored licence's pack decides (a paid licence on a Community image is paid); a token whose
    signature does not verify, or anything that cannot be told, counts as paid (fail closed).
    Round 6: both stored copies decide (Redis and the licence folder): free only when every present
    token verifies and is a free pack. A copy that cannot be read raises here and counts as paid.
    Round 6b: "no licence" only when Redis answered with no token and no licence file exists; Redis
    off or not answering, or a licence file that cannot be read, is "cannot tell" and counts as paid."""
    try:
        from ..redis_call import redis_call
        from .entitlements import FREE_PACKS, is_community_lite_pack, is_community_standard_pack
        from .schema import LicenseStatus
        from .store import _ACTIVE_TOKEN_KEY, _active_path
        from .verify import verify_license_token

        client = database.redis_client
        if client is None:
            return True
        raw = await redis_call(client.get, _ACTIVE_TOKEN_KEY)
        try:
            on_file = _active_path().read_text(encoding="utf-8")
        except FileNotFoundError:
            on_file = ""
        tokens = [t for t in (str(raw or "").strip(), on_file.strip()) if t]
        for token in tokens:
            payload, status, _msg = verify_license_token(token, now=wall)
            if status == LicenseStatus.INVALID:
                return True
            pack = str(payload.pack_type or "")
            free = pack.strip().lower() in FREE_PACKS or is_community_lite_pack(pack)
            if not (free or is_community_standard_pack(pack)):
                return True
        return False
    except Exception:
        logger.warning("Licence pack could not be read; treated as paid", exc_info=True)
        return True


def _projected(at: int, mono_at: float, mono: float) -> tuple[int, float] | None:
    """Where a licence clock that stood at ``at`` (monotonic ``mono_at``) stands at ``mono``, and the
    monotonic instant that value stands for (so whole-second rounding never loses time)."""
    if mono < mono_at:
        return None
    projected = at + int(mono - mono_at)
    return projected, mono_at + (projected - at)


def _licence_now(
    wall: int, high: int, anchors: dict[str, tuple[int, float]], boot: str | None, mono: float
) -> tuple[int, float]:
    """The licence clock, and the monotonic instant it stands for."""
    best, best_mono = max(wall, high), mono
    if boot is not None and boot in anchors:
        projected = _projected(*anchors[boot], mono)
        if projected is not None and projected[0] >= best:
            best, best_mono = projected
    return best, best_mono


async def advance_licence_clock(now: int | None = None) -> LicenceClock:
    """Read the licence clock from every copy and record where it stands on every copy (never raises).

    ``verified`` is False when a licence is on the box (or that cannot be told, round 6b) and no copy
    can be read: the caller must not judge the licence on the wall clock then (round 3, fail closed).
    """
    global _seen
    wall = int(now if now is not None else time.time())
    skew = _skew()
    client = database.redis_client
    mono = _monotonic()
    seen = _seen if client is not None and _seen is not None and _seen[0] is client else None
    from_seen = _projected(seen[1], seen[2], mono) if seen is not None else None
    copies = await _read_copies(client)
    mark = copies.mark
    if not mark and from_seen is None and await _paid_licence_on_box(wall):
        # Fail closed: a licence is here (or that cannot be told) and no copy says where its clock
        # stands. Write nothing, so the wall clock never becomes the licence clock (the superadmin
        # reset is the audited way).
        return LicenceClock(wall, wall, skew, verified=False)
    boot = _boot_id()
    anchors = copies.anchors
    licence_now, anchor_mono = _licence_now(wall, mark, anchors, boot, mono)
    if (
        from_seen is not None
        and (copies.redis is None or not seen[3] or not mark)
        and from_seen[0] > licence_now
    ):
        # What this process saw still counts (fail closed): Redis cannot be read, this process could
        # not store it there, or no copy holds a licence clock any more.
        licence_now, anchor_mono = from_seen
    stored = bool(seen is not None and seen[3])  # Redis did not answer: keep what this process knew
    if copies.redis is not None:
        stored = True
        try:
            if licence_now > copies.redis[0]:
                await client.set(HIGHWATER_KEY, str(licence_now))  # type: ignore[union-attr]
            if boot is not None:
                anchors[boot] = (licence_now, anchor_mono)
                keep = sorted(anchors.items(), key=lambda kv: kv[1][0], reverse=True)[:_MAX_ANCHORS]
                await client.set(ANCHORS_KEY, json.dumps({k: [v[0], v[1]] for k, v in keep}, separators=(",", ":")))  # type: ignore[union-attr]
        except Exception:
            stored = False
            logger.warning("License clock write failed", exc_info=True)
    if copies.file_state != "off" and licence_now > copies.file_mark:
        await to_thread(_file_write, licence_now)
    if copies.mongo is not None and copies.mongo_state != "unreadable" and licence_now > copies.mongo_mark:
        await _mongo_write(copies.mongo, licence_now)
    if client is not None:
        _seen = (client, licence_now, anchor_mono, stored)
    return LicenceClock(wall, licence_now, skew)


async def licence_clock_tick_task(interval: float = TICK_SECONDS) -> None:
    """Background leader job: advance the licence clock about once a minute, so the time an idle box
    spends running still counts after its clock is set back and it is rebooted."""
    logger.info("Licence clock tick started (interval=%ss)", interval)
    while True:
        if database.shutdown_event is not None and database.shutdown_event.is_set():
            return
        if not database.background_leader:
            return
        try:
            await advance_licence_clock()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("Licence clock tick failed", exc_info=True)
        await asyncio.sleep(interval)


async def check_and_bump_clock(now: int | None = None) -> str | None:
    """Advance the licence clock; return a description when the wall clock is behind it (else None).

    Kept for callers of the X5 API. Since W6F LABA-12 a clock behind the licence clock no longer
    makes the licence invalid: licence dates are judged on ``advance_licence_clock().licence_now``.
    """
    clock = await advance_licence_clock(now)
    return clock.describe() if clock.rolled_back else None


async def clock_state(now: int | None = None) -> dict[str, Any]:
    """Read-only view for the console, ST-09 and support: is the wall clock behind the licence clock,
    and which copies of the licence clock answer (``copies``)?"""
    ts = int(now if now is not None else time.time())
    skew = _skew()
    client = database.redis_client
    copies = await _read_copies(client)
    mark = copies.mark
    mono = _monotonic()
    licence_now = _licence_now(ts, mark, copies.anchors, _boot_id(), mono)[0]
    seen = _seen if client is not None and _seen is not None and _seen[0] is client else None
    if seen is not None and (copies.redis is None or not seen[3] or not mark):
        projected = _projected(seen[1], seen[2], mono)
        if projected is not None and projected[0] > licence_now:
            licence_now = projected[0]
    # Round 5: with no copy readable and a paid licence here, the licence clock is not known: say so,
    # and never show the wall clock in its place.
    verified = bool(mark or seen is not None or not await _paid_licence_on_box(ts))
    clock = LicenceClock(ts, licence_now, skew)
    return {
        "now": ts,
        "highwater": mark or None,
        "licence_clock": licence_now if verified else None,
        "behind_seconds": clock.behind_seconds if verified else 0,
        "skew_seconds": skew,
        "rolled_back": clock.rolled_back if verified else False,
        "verified": verified,
        "copies": copies.states(),
    }


async def reset_highwater(now: int | None = None) -> dict[str, int | None]:
    """Line the licence clock up with the wall clock on every copy (VM snapshot revert, a clock that
    ran ahead).

    Caller must audit first; this does not. Raises when Redis is unavailable, or when a copy cannot
    be lined up: the highest copy wins, so a copy that kept the old lead would bring it back. The
    database copy is written first and Redis last, so a refusal leaves the old lead in place.
    """
    global _seen
    ts = int(now if now is not None else time.time())
    client = database.redis_client
    if client is None:
        raise RuntimeError("license store unavailable")
    before = await _read_copies(client)
    if before.redis is None:
        raise RuntimeError("the licence store (Redis) did not answer")
    if before.mongo is not None and (
        before.mongo_state == "unreadable" or not await _mongo_write(before.mongo, ts, op="$set")
    ):
        raise RuntimeError("the database copy of the licence clock could not be reset")
    if before.file_state != "off" and not await to_thread(_file_write, ts):
        if (await to_thread(_file_read))[0] > ts:
            raise RuntimeError("the licence folder copy of the licence clock could not be reset")
    await client.set(HIGHWATER_KEY, str(ts))  # type: ignore[attr-defined]
    boot = _boot_id()
    anchors = {boot: [ts, _monotonic()]} if boot is not None else {}
    await client.set(ANCHORS_KEY, json.dumps(anchors, separators=(",", ":")))  # type: ignore[attr-defined]
    _seen = None  # the reset is stored: this process must not bring the old lead back
    previous = before.mark or None
    logger.warning("License clock high-water reset: previous=%s new=%s", previous, ts)
    return {"previous": previous, "new": ts}
