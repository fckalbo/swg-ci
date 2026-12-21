"""W6F LABA-12: a corrected clock is not a forged licence.

Lab A S08 (2026-12-20): chrony stepped a clock that had run 20 min ahead back to the right time.
The licence then read INVALID ("Licence not valid on this appliance", hint "wrong appliance,
tampered or unknown key") for 14 minutes and, from the code, every licensed feature read off.
A box booted hours ahead would have stayed "not valid" for hours.

These tests drive the licence through ``resolve_license_context`` (and activation) on a simulated
appliance whose clocks the test controls:

- ``wall``: what ``date`` says (``store.time`` / ``verify.time``); NTP or a person can step it;
- ``mono``: real seconds since boot (``clock_guard._monotonic``); stepping the wall clock does not
  move it, a reboot starts it again;
- ``boot``: the kernel boot id (``clock_guard._boot_id``).

Both sides are tested: the correction (licensed features stay on, the licence is not blamed, a
separate clock notice) and the attack (a clock set back never revives an expired licence, including
the small repeated set-backs below the 300 s skew that the old high-water let through).
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.licensing import clock_guard, identity, store, verify
from sidecar.app.licensing.manager import LicenseManager
from sidecar.app.licensing.schema import Feature, LicenseStatus

DAY = 86400
# A fixed, realistic "true time" (2026-12-20T18:43:22Z, Lab A S08 start). Every clock here is simulated.
REAL = 1_797_792_202
SKEW = 300


class _Redis:
    """Just enough of the async Redis client for the licence store and the clock guard."""

    def __init__(self) -> None:
        self.data: dict[str, str] = {}

    async def get(self, key: Any) -> str | None:
        return self.data.get(str(key))

    async def set(self, key: Any, value: Any, **_kw: Any) -> bool:
        self.data[str(key)] = str(value)
        return True

    async def incr(self, key: Any) -> int:
        cur = int(self.data.get(str(key), "0") or "0") + 1
        self.data[str(key)] = str(cur)
        return cur

    async def delete(self, *keys: Any) -> int:
        n = 0
        for k in keys:
            if self.data.pop(str(k), None) is not None:
                n += 1
        return n


class _Box:
    """The simulated appliance clocks."""

    def __init__(self, wall: int) -> None:
        self.wall = float(wall)
        self.mono = 1000.0
        self.boot = "boot-a"

    def run(self, seconds: float) -> None:
        """Real time passes: both clocks move."""
        self.wall += seconds
        self.mono += seconds

    def step_wall(self, to: float) -> None:
        """The wall clock is stepped (NTP correction, or someone sets it): monotonic does not move."""
        self.wall = float(to)

    def reboot(self, *, wall: float) -> None:
        self.boot = "boot-b" if self.boot == "boot-a" else "boot-a"
        self.mono = 5.0
        self.wall = float(wall)


def _pem_pair() -> tuple[str, str]:
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
    public_pem = private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    return private_pem, public_pem


def _payload(**over: Any) -> dict[str, Any]:
    base = {
        "lic_id": "lic-laba12",
        "deployment_id": "dep-laba12",
        "customer_name": "Lab A",
        "customer_id": "cus-laba",
        "issued_at": REAL - 30 * DAY,
        "expires_at": REAL + 365 * DAY,
        "max_users": 100,
        "enabled_features": ["category_blocking"],
        "pack_type": "business",
        "jti": "jti-laba12",
        "issuer": "amastan-vendor",
    }
    base.update(over)
    return base


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    priv, pub = _pem_pair()
    pub_path = tmp_path / "vendor_ed25519.pub"
    pub_path.write_text(pub, encoding="utf-8")
    monkeypatch.setattr(config_mod, "SWG_LICENSE_PUBLIC_KEY_PATH", str(pub_path))
    monkeypatch.setattr(config_mod, "SWG_LICENSE_KEYRING_DIR", "")
    monkeypatch.setattr(config_mod, "SWG_SEALED_IMAGE", False)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_DEFAULT_GRACE_DAYS", 30)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_CLOCK_SKEW_SECONDS", SKEW)
    monkeypatch.setattr(config_mod, "SWG_DATA_ROOT", str(tmp_path), raising=False)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ACTIVE_PATH", str(tmp_path / "license" / "active.token"), raising=False)
    monkeypatch.setattr(database_mod, "admin_audit_collection", None, raising=False)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", None, raising=False)
    verify._load_vendor_public_key.cache_clear()

    redis = _Redis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    b = _Box(REAL)
    fake_time = SimpleNamespace(time=lambda: b.wall, monotonic=lambda: b.mono)
    monkeypatch.setattr(store, "time", fake_time)
    monkeypatch.setattr(verify, "time", fake_time)
    monkeypatch.setattr(clock_guard, "time", fake_time)
    # raising=False: these hooks are what the fix reads; on the old code they are simply unused.
    monkeypatch.setattr(clock_guard, "_monotonic", lambda: b.mono, raising=False)
    monkeypatch.setattr(clock_guard, "_boot_id", lambda: b.boot, raising=False)
    # Round 2: what this process has already seen starts empty in every test.
    monkeypatch.setattr(clock_guard, "_seen", None, raising=False)

    async def _bound(*_a: Any, **_k: Any) -> None:
        return None

    monkeypatch.setattr(identity, "binding_problem", _bound)
    store._invalidate_cache()

    def install(**over: Any) -> str:
        token = verify.issue_license_token_for_tests(_payload(**over), private_key_pem=priv, kid="amastan-2026-1")
        # Round 3: a licence on a box comes with its licence clock (activation starts it). A licence
        # with no licence clock anywhere cannot be verified (test_w6f_laba12_licence_clock_copies).
        redis.data.setdefault("swg:license:clock:highwater", str(int(b.wall)))
        redis.data["swg:license:active:token"] = token
        store._invalidate_cache()
        return token

    def mint(**over: Any) -> str:
        return verify.issue_license_token_for_tests(_payload(**over), private_key_pem=priv, kid="amastan-2026-1")

    yield SimpleNamespace(clock=b, redis=redis, install=install, mint=mint, pub=str(pub_path))
    store._invalidate_cache()
    verify._load_vendor_public_key.cache_clear()


async def _ctx():
    return await store.resolve_license_context(force_refresh=True)


# --- the correction (LABA-12): licensed features stay on, the licence is not blamed -----------------


@pytest.mark.asyncio
async def test_ntp_correcting_a_clock_20_min_ahead_keeps_the_licence_valid(box) -> None:
    """Lab A S08: chrony stopped, clock +20 min for ~4 min, chrony back (makestep) — INVALID for 14 min."""
    box.install()
    c = box.clock
    assert (await _ctx()).status == LicenseStatus.ACTIVE

    c.step_wall(REAL + 1200)  # +20 min
    c.run(240)
    assert (await _ctx()).status == LicenseStatus.ACTIVE

    c.step_wall(REAL + 240)  # chrony steps back to the true time
    ctx = await _ctx()
    assert ctx.status == LicenseStatus.ACTIVE, ctx.message
    assert ctx.is_valid and ctx.has_feature(Feature.CATEGORY_BLOCKING)
    assert "tamper" not in ctx.message.lower() and "not valid" not in ctx.message.lower()

    for _ in range(14):  # the 14 minutes S08 saw "Licence not valid"
        c.run(60)
        ctx = await _ctx()
        assert ctx.status == LicenseStatus.ACTIVE, ctx.message
        assert ctx.has_feature(Feature.CATEGORY_BLOCKING)


@pytest.mark.asyncio
async def test_booted_hours_ahead_then_corrected_keeps_the_licence_valid(box) -> None:
    """A box whose hardware clock is 6 h ahead boots, sees the licence, then NTP corrects it."""
    box.install()
    c = box.clock
    c.reboot(wall=REAL + 6 * 3600)
    assert (await _ctx()).status == LicenseStatus.ACTIVE

    c.run(120)
    c.step_wall(REAL + 120)
    for _ in range(7):  # the next 7 hours, hour by hour
        ctx = await _ctx()
        assert ctx.status == LicenseStatus.ACTIVE, ctx.message
        assert ctx.has_feature(Feature.CATEGORY_BLOCKING)
        c.run(3600)


@pytest.mark.asyncio
async def test_correction_raises_a_separate_clock_notice_not_licence_invalid(box, monkeypatch) -> None:
    from sidecar.app.licensing import routes as lic_routes
    from sidecar.app.notifications import inbox, preferences

    box.install()
    c = box.clock
    await _ctx()
    c.step_wall(REAL + 1200)
    c.run(240)
    await _ctx()
    c.step_wall(REAL + 240)
    store._invalidate_cache()

    opened: dict[str, dict[str, Any]] = {}
    resolved: list[str] = []

    async def _upsert(key: str, **kw: Any) -> None:
        opened[key] = kw

    async def _resolve(key: str) -> None:
        resolved.append(key)

    async def _util(_ctx: Any) -> dict[str, Any]:
        return {}

    monkeypatch.setattr(inbox, "upsert_firing", _upsert)
    monkeypatch.setattr(inbox, "resolve", _resolve)
    monkeypatch.setattr(lic_routes, "_build_utilization", _util)

    await inbox.sync_licence()

    assert "lic:licence.invalid" not in opened, opened.get("lic:licence.invalid")
    assert "lic:licence.invalid" in resolved
    notice = opened.get("lic:licence.clock_behind")
    assert notice is not None, sorted(opened)
    assert notice["severity"] == "warning"
    assert "20 min" in notice["summary"]
    title, todo = inbox.GUIDANCE["licence.clock_behind"]
    words = f"{title} {todo}".lower()
    assert "clock" in title.lower()
    assert "tamper" not in words and "not valid" not in words and "wrong appliance" not in words
    assert "nothing" in todo.lower() and "switched off" in todo.lower()
    # A licence notice: the daily digest by default, never the shared chat channel.
    assert preferences.category_for("licence.clock_behind", "warning") == "licence"


@pytest.mark.asyncio
async def test_a_clock_within_the_skew_raises_no_notice(box) -> None:
    box.install()
    c = box.clock
    await _ctx()
    c.step_wall(REAL - 200)  # NTP trims 200 s: under the 300 s skew
    ctx = await _ctx()
    assert ctx.status == LicenseStatus.ACTIVE
    assert ctx.clock_behind_seconds == 0


# --- the attack: a clock set back to stretch a licence is still caught --------------------------


@pytest.mark.asyncio
async def test_clock_set_back_does_not_revive_an_expired_licence(box) -> None:
    box.install(issued_at=REAL - 400 * DAY, expires_at=REAL - 40 * DAY, grace_until=REAL - 10 * DAY)
    c = box.clock
    ctx = await _ctx()
    assert ctx.status == LicenseStatus.EXPIRED

    c.step_wall(REAL - 60 * DAY)  # back to before the expiry date
    for _ in range(4):
        ctx = await _ctx()
        assert not ctx.is_valid
        assert not ctx.has_feature(Feature.CATEGORY_BLOCKING)
        # Honest: the licence did expire; it is judged on the licence clock, not on the clock set back.
        assert ctx.status == LicenseStatus.EXPIRED, ctx.message
        c.run(3600)


@pytest.mark.asyncio
async def test_small_repeated_set_backs_cannot_freeze_the_licence(box) -> None:
    """The "freeze": set the clock back 4 min every 4 min. Each step is under the 300 s skew, so the
    old high-water never tripped and the licence never aged. Real time still passes."""
    box.install(expires_at=REAL + 600, grace_until=REAL + 600)  # 10 minutes left, no grace
    c = box.clock
    assert (await _ctx()).status == LicenseStatus.ACTIVE
    for _ in range(12):  # 48 minutes of real time
        c.run(240)
        await _ctx()
        c.step_wall(c.wall - 240)
        ctx = await _ctx()
    assert c.wall == REAL  # the wall clock never moved forward
    assert not ctx.is_valid, ctx.status
    assert ctx.status == LicenseStatus.EXPIRED


@pytest.mark.asyncio
async def test_a_big_set_back_gains_nothing_and_takes_nothing(box) -> None:
    box.install(expires_at=REAL + 3600, grace_until=REAL + 3600)  # one hour left, no grace
    c = box.clock
    assert (await _ctx()).status == LicenseStatus.ACTIVE
    c.step_wall(REAL - DAY)  # one day back
    ctx = await _ctx()
    # The hour that is genuinely left still counts: features do not go off because the clock moved...
    assert ctx.status == LicenseStatus.ACTIVE, ctx.message
    # ...and the day the clock went back is not added to the licence.
    c.run(2 * 3600)
    ctx = await _ctx()
    assert not ctx.is_valid
    assert ctx.status == LicenseStatus.EXPIRED


@pytest.mark.asyncio
async def test_a_reboot_with_the_clock_set_back_does_not_reset_the_licence_clock(box) -> None:
    box.install(expires_at=REAL + 3600, grace_until=REAL + 3600)
    c = box.clock
    c.run(3000)
    assert (await _ctx()).status == LicenseStatus.ACTIVE  # 10 min left

    c.reboot(wall=REAL - DAY)  # new boot, clock one day back
    ctx = await _ctx()
    assert ctx.status == LicenseStatus.ACTIVE, ctx.message  # the 10 minutes still count
    c.run(1200)
    ctx = await _ctx()
    assert not ctx.is_valid
    assert ctx.status == LicenseStatus.EXPIRED


@pytest.mark.asyncio
async def test_two_sidecars_reading_at_once_do_not_count_time_twice(box) -> None:
    box.install()
    c = box.clock
    await _ctx()
    c.step_wall(REAL - DAY)
    first = await clock_guard.advance_licence_clock()
    second = await clock_guard.advance_licence_clock()  # another worker, same instant
    assert first.licence_now == second.licence_now == REAL
    c.run(60)
    a = await clock_guard.advance_licence_clock()
    b = await clock_guard.advance_licence_clock()
    assert a.licence_now == b.licence_now == REAL + 60


@pytest.mark.asyncio
async def test_frequent_reads_do_not_lose_time_to_rounding(box) -> None:
    """Workers read the licence clock more than once a second while the wall clock is held back:
    every real second still counts (no whole-second rounding loss between reads)."""
    box.install()
    c = box.clock
    await _ctx()
    for _ in range(1000):
        c.run(0.9)
        c.step_wall(REAL)
        await clock_guard.advance_licence_clock()
    clock = await clock_guard.advance_licence_clock()
    assert clock.licence_now >= REAL + 899, clock


@pytest.mark.asyncio
async def test_without_redis_the_licence_is_judged_on_the_copies_that_answer(box, monkeypatch) -> None:
    """Round 3 (was: "judged on the wall clock"): with no Redis at all, the licence clock still comes
    from its other copies (here the licence folder). With no copy at all, a licence on the box
    cannot be verified: fail closed, never the wall clock."""
    box.install()
    token = box.redis.data["swg:license:active:token"]
    assert (await _ctx()).status == LicenseStatus.ACTIVE  # the box ran: its copies hold the licence clock

    async def _token() -> str:
        return token

    monkeypatch.setattr(database_mod, "redis_client", None)
    monkeypatch.setattr(store, "_load_token_from_redis", _token)
    monkeypatch.setattr(clock_guard, "_seen", None, raising=False)
    ctx = await _ctx()
    assert ctx.status == LicenseStatus.ACTIVE, ctx.message

    (Path(config_mod.SWG_LICENSE_ACTIVE_PATH).parent / "licence-clock.json").unlink()
    ctx = await _ctx()
    assert not ctx.is_valid
    assert ctx.status.value == "UNVERIFIED", ctx.status


@pytest.mark.asyncio
async def test_superadmin_reset_lines_the_licence_clock_up_and_stays_lined_up(box) -> None:
    box.install()
    c = box.clock
    await _ctx()
    c.step_wall(REAL + 1200)
    await _ctx()
    c.step_wall(REAL)
    await _ctx()
    assert (await clock_guard.clock_state())["rolled_back"] is True

    await clock_guard.reset_highwater(int(c.wall))
    c.run(600)  # the old lead must not come back from a stale record
    assert (await clock_guard.clock_state())["rolled_back"] is False
    ctx = await _ctx()
    assert ctx.status == LicenseStatus.ACTIVE
    assert ctx.clock_behind_seconds == 0


# --- activation --------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_activation_after_a_correction_is_accepted(box) -> None:
    c = box.clock
    c.step_wall(REAL + 1200)
    await clock_guard.check_and_bump_clock(int(c.wall))  # the box saw the fast clock
    c.step_wall(REAL)
    token = box.mint()
    ctx = await LicenseManager(public_key_path=box.pub).activate(token, actor="superadmin")
    assert ctx.status == LicenseStatus.ACTIVE, ctx.message
    assert box.redis.data.get("swg:license:active:token") == token


@pytest.mark.asyncio
async def test_activation_of_an_expired_token_with_the_clock_set_back_is_refused(box) -> None:
    c = box.clock
    await clock_guard.check_and_bump_clock(int(c.wall))  # the box has seen today's date
    c.step_wall(REAL - 30 * DAY)
    token = box.mint(issued_at=REAL - 400 * DAY, expires_at=REAL - 10 * DAY, grace_until=REAL - 5 * DAY)
    ctx = await LicenseManager(public_key_path=box.pub).activate(token, actor="superadmin")
    assert not ctx.is_valid
    assert "swg:license:active:token" not in box.redis.data


# --- round 2 (CTO ruling 2026-12-20): what the notice says, the leader tick, fail closed ------------


class _Flaky(_Redis):
    """The licence store, which can stop answering (``down``) or refuse licence-clock writes
    (``clock_writes_fail``: Redis out of memory with noeviction, or a read-only replica after a
    failover). One object throughout, like the sidecar's one Redis client."""

    def __init__(self, data: dict[str, str]) -> None:
        super().__init__()
        self.data = data
        self.down = False
        self.clock_writes_fail = False

    async def get(self, key: Any) -> str | None:
        if self.down:
            raise ConnectionError("Connection refused")
        return await super().get(key)

    async def set(self, key: Any, value: Any, **kw: Any) -> bool:
        if self.down:
            raise ConnectionError("Connection refused")
        if self.clock_writes_fail and str(key).startswith("swg:license:clock:"):
            raise ConnectionError("READONLY You can't write against a read only replica.")
        return await super().set(key, value, **kw)


def _flaky(box: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> _Flaky:
    store_ = _Flaky(box.redis.data)
    monkeypatch.setattr(database_mod, "redis_client", store_)
    return store_


def _drive_the_tick(box: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, *, minutes: int) -> list[float]:
    """Let ``licence_clock_tick_task`` run for ``minutes`` beats of real time, then lose leadership.

    Each sleep of the tick lets that much real time pass on the simulated box. Nothing else reads the
    licence meanwhile: nobody browses and no PC checks in (an idle box)."""
    import asyncio

    slept: list[float] = []

    async def _sleep(seconds: float) -> None:
        slept.append(seconds)
        box.clock.run(seconds)
        if len(slept) >= minutes:
            database_mod.background_leader = False

    monkeypatch.setattr(database_mod, "background_leader", True)
    monkeypatch.setattr(database_mod, "shutdown_event", None)  # a TestClient elsewhere may have left it set
    monkeypatch.setattr(
        clock_guard, "asyncio", SimpleNamespace(sleep=_sleep, CancelledError=asyncio.CancelledError), raising=False
    )
    return slept


async def _notice(box: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any] | None:
    """Run the licence inbox sync and return the clock notice it raised (or None)."""
    from sidecar.app.licensing import routes as lic_routes
    from sidecar.app.notifications import inbox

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
    return opened.get("lic:licence.clock_behind")


@pytest.mark.asyncio
async def test_the_clock_notice_says_how_much_licence_time_was_lost_and_who_can_give_it_back(
    box, monkeypatch
) -> None:
    from sidecar.app.notifications import inbox

    box.install()
    c = box.clock
    await _ctx()
    c.step_wall(REAL + 1200)
    c.run(240)
    await _ctx()
    c.step_wall(REAL + 240)  # time sync corrects a clock that ran 20 min ahead

    notice = await _notice(box, monkeypatch)
    assert notice is not None
    # How much licence time was lost, in plain words, first.
    assert notice["summary"].startswith("Licence time lost: 20 min"), notice["summary"]
    assert "ends 20 min early" in notice["summary"], notice["summary"]
    title, todo = inbox.GUIDANCE["licence.clock_behind"]
    # Who can give it back, and where: the console button or the command, not an API path.
    assert "superadmin" in todo
    assert "Reset licence clock" in todo and "swg-admin license clock-reset" in todo
    assert "POST /admin" not in todo
    assert "nothing" in todo.lower() and "switched off" in todo.lower()


@pytest.mark.asyncio
async def test_an_idle_box_set_back_and_rebooted_gains_nothing(box, monkeypatch) -> None:
    """Nobody browses and no PC checks in for 6 h, so nothing reads the licence. The clock is then
    set back 6 h and the box rebooted. Before round 2 the licence clock only moved when something
    read it, so those 6 idle hours were handed back. The leader tick keeps it moving."""
    box.install(expires_at=REAL + 3 * 3600, grace_until=REAL + 3 * 3600)  # 3 h left, no grace
    c = box.clock
    assert (await _ctx()).status == LicenseStatus.ACTIVE

    slept = _drive_the_tick(box, monkeypatch, minutes=6 * 60)
    await clock_guard.licence_clock_tick_task()
    assert slept and max(slept) <= 60  # about every minute
    assert c.wall == REAL + 6 * 3600

    c.reboot(wall=REAL)  # set back 6 h, then rebooted
    clock = await clock_guard.advance_licence_clock()
    assert clock.licence_now >= REAL + 6 * 3600 - 60, clock  # at most one tick lost
    ctx = await _ctx()
    assert not ctx.is_valid
    assert ctx.status == LicenseStatus.EXPIRED, ctx.message


@pytest.mark.asyncio
async def test_the_tick_only_runs_on_the_background_leader(box, monkeypatch) -> None:
    import asyncio
    import inspect

    from sidecar.app import async_runtime
    from sidecar.app import main as app_main

    assert "licence_clock_tick" in app_main._LEADER_BACKGROUND_TASK_NAMES
    leader_src = inspect.getsource(app_main._start_leader_background_workers)
    assert "licence_clock_tick_task()" in leader_src and 'name="licence_clock_tick"' in leader_src

    # Not the leader: the tick returns at once and writes nothing.
    monkeypatch.setattr(database_mod, "shutdown_event", None)
    monkeypatch.setattr(database_mod, "background_leader", False)
    await asyncio.wait_for(clock_guard.licence_clock_tick_task(), timeout=5)
    assert clock_guard.HIGHWATER_KEY not in box.redis.data

    # Losing leadership cancels it, like the other leader jobs.
    monkeypatch.setattr(database_mod, "background_leader", True)
    t = async_runtime.create_tracked_task(clock_guard.licence_clock_tick_task(), name="licence_clock_tick")
    await asyncio.sleep(0)
    await app_main._demote_leader_background_workers()
    assert t.cancelled()


@pytest.mark.asyncio
async def test_when_the_tick_cannot_write_the_next_check_still_uses_the_highest_value_seen(box, monkeypatch) -> None:
    """Fail closed: the licence store refuses licence-clock writes from boot on, so nothing the tick
    sees is stored. The clock is set back 6 h: the next licence check still starts from the
    highest value this process saw, not from the clock set back."""
    box.install(expires_at=REAL + 3 * 3600, grace_until=REAL + 3 * 3600)
    flaky = _flaky(box, monkeypatch)
    flaky.clock_writes_fail = True
    c = box.clock
    for _ in range(6 * 60):  # what the tick does, once a minute
        await clock_guard.advance_licence_clock()
        c.run(60)
    assert flaky.data[clock_guard.HIGHWATER_KEY] == str(REAL)  # nothing the tick saw reached Redis

    c.step_wall(REAL)  # set back 6 h
    ctx = await _ctx()
    assert not ctx.is_valid
    assert ctx.status == LicenseStatus.EXPIRED, ctx.message


@pytest.mark.asyncio
async def test_when_the_licence_store_is_down_the_licence_clock_does_not_fall_back_to_the_wall_clock(
    box, monkeypatch
) -> None:
    box.install()
    flaky = _flaky(box, monkeypatch)
    c = box.clock
    await _ctx()
    for _ in range(60):
        c.run(60)
        await clock_guard.advance_licence_clock()
    seen = (await clock_guard.advance_licence_clock()).licence_now
    assert seen == REAL + 3600

    flaky.down = True
    c.run(60)
    c.step_wall(REAL - DAY)  # the store is down and the clock is set back a day
    clock = await clock_guard.advance_licence_clock()
    assert clock.licence_now >= seen + 60, clock
    assert clock.rolled_back


@pytest.mark.asyncio
async def test_a_reset_after_the_store_came_back_lines_the_clocks_up_and_stays(box, monkeypatch) -> None:
    """The fail-closed memory must not bring an old lead back after a superadmin reset."""
    box.install()
    flaky = _flaky(box, monkeypatch)
    c = box.clock
    await _ctx()
    c.step_wall(REAL + 1200)  # ran 20 min ahead...
    flaky.clock_writes_fail = True
    await clock_guard.advance_licence_clock()  # ...and that was seen while writes failed
    flaky.clock_writes_fail = False  # the store is back
    await clock_guard.advance_licence_clock()
    assert int(flaky.data[clock_guard.HIGHWATER_KEY]) == REAL + 1200  # what was seen is stored now
    c.step_wall(REAL)  # time sync corrects it
    assert (await clock_guard.clock_state())["rolled_back"] is True

    await clock_guard.reset_highwater(int(c.wall))
    c.run(600)
    clock = await clock_guard.advance_licence_clock()
    assert clock.licence_now == int(c.wall), clock
    assert (await clock_guard.clock_state())["rolled_back"] is False
