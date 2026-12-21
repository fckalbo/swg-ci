"""W6F LABA-12 round 6b (CTO ruling on the round-6 open item, 2026-12-21).

"No licence" and "cannot tell" are not the same. With no copy of the licence clock left, the box starts
the clock from the wall clock only when Redis answered with no licence token and no licence file
exists. When Redis or the licence file cannot be read, nothing is seeded and nothing is written, and
``clock_state`` says ``verified=False``, as for a paid licence whose clock is unknown. A Redis outage on
a box that still has a copy of the licence clock (or remembers it) behaves as before.
"""

from __future__ import annotations

import os

import pytest

from sidecar.app import database as database_mod
from sidecar.app.licensing import clock_guard, store
from sidecar.app.licensing.schema import LicenseStatus
from sidecar.tests.test_w6f_laba12_licence_clock import (  # noqa: F401  (box is a fixture)
    DAY,
    REAL,
    box,
)
from sidecar.tests.test_w6f_laba12_licence_clock_copies import (  # noqa: F401  (copies is a fixture)
    _ctx,
    _expired_licence_running,
    _redis_down,
    _restart,
    _wipe_every_copy,
    copies,
)

HIGHWATER = "swg:license:clock:highwater"
TOKEN_KEY = "swg:license:active:token"


def _wipe_redis_clock(copies) -> None:  # noqa: F811
    for key in [k for k in copies.redis.data if k.startswith("swg:license:clock:")]:
        del copies.redis.data[key]


async def _not_verified_and_nothing_written(copies) -> None:  # noqa: F811
    for _ in range(3):
        clock = await clock_guard.advance_licence_clock()
        assert clock.verified is False
    assert HIGHWATER not in copies.redis.data
    assert not copies.file.exists()
    assert copies.mongo.docs == {}
    state = await clock_guard.clock_state()
    assert state["verified"] is False and state["licence_clock"] is None
    assert state["rolled_back"] is False and state["behind_seconds"] == 0


# --- cannot tell: nothing is seeded ------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("in_redis", ["paid", "nothing"])
@pytest.mark.parametrize("redis", ["down", "off"])
async def test_redis_that_cannot_be_read_and_no_licence_file_seeds_nothing(
    box, copies, monkeypatch, in_redis, redis  # noqa: F811
) -> None:
    """Redis may hold a paid licence it cannot show (the box was upgraded before the token file, or
    the file was removed): 'no token read' is not 'no licence'."""
    if in_redis == "paid":
        box.install(
            pack_type="business", issued_at=REAL - 400 * DAY, expires_at=REAL - 40 * DAY, grace_until=REAL - 10 * DAY
        )
    _wipe_redis_clock(copies)
    assert not (copies.folder / "active.token").exists()
    box.clock.reboot(wall=REAL - 60 * DAY)
    _restart(monkeypatch)
    if redis == "down":
        _redis_down(copies, monkeypatch)
    else:
        monkeypatch.setattr(database_mod, "redis_client", None)

    await _not_verified_and_nothing_written(copies)


@pytest.mark.asyncio
async def test_a_licence_file_that_cannot_be_read_with_redis_empty_seeds_nothing(box, copies, monkeypatch) -> None:  # noqa: F811
    if os.geteuid() == 0:
        pytest.skip("root reads a mode-000 file")
    store._write_token_file(box.mint(pack_type="business"))
    token_file = copies.folder / "active.token"
    assert TOKEN_KEY not in copies.redis.data  # Redis answers, with no licence token
    _restart(monkeypatch)
    os.chmod(token_file, 0o000)
    try:
        await _not_verified_and_nothing_written(copies)
    finally:
        os.chmod(token_file, 0o600)


# --- no licence, known: seeds as before -------------------------------------------------------------


@pytest.mark.asyncio
async def test_redis_answers_no_token_and_no_licence_file_seeds_as_before(box, copies) -> None:  # noqa: F811
    assert TOKEN_KEY not in copies.redis.data and not (copies.folder / "active.token").exists()
    clock = await clock_guard.advance_licence_clock()
    assert clock.verified is True and clock.licence_now == REAL
    assert int(copies.redis.data[HIGHWATER]) == REAL
    assert copies.file.exists() and copies.mongo.mark() == REAL
    assert (await clock_guard.clock_state())["verified"] is True


# --- a Redis outage with a clock copy left: unchanged ------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("left", ["file", "database"])
async def test_redis_down_with_a_clock_copy_left_is_unchanged(box, copies, monkeypatch, left) -> None:  # noqa: F811
    await _expired_licence_running(box, copies)
    if left == "file":
        copies.mongo.docs.clear()
    else:
        copies.file.unlink()
    box.clock.reboot(wall=REAL - 60 * DAY)
    _restart(monkeypatch)
    _redis_down(copies, monkeypatch)

    clock = await clock_guard.advance_licence_clock()
    assert clock.verified is True and clock.licence_now == REAL + 300
    assert clock.rolled_back
    state = await clock_guard.clock_state()
    assert state["verified"] is True and state["licence_clock"] == REAL + 300
    assert (await _ctx()).status == LicenseStatus.EXPIRED  # the clock set back revives nothing


@pytest.mark.asyncio
async def test_redis_down_with_every_copy_gone_but_remembered_is_unchanged(box, copies, monkeypatch) -> None:  # noqa: F811
    await _expired_licence_running(box, copies)
    _redis_down(copies, monkeypatch)
    await _wipe_every_copy(copies)

    clock = await clock_guard.advance_licence_clock()
    assert clock.verified is True and clock.licence_now >= REAL + 300
