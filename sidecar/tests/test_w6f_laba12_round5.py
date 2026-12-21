"""W6F LABA-12 round 5 (security review 2, reports/w6f-laba-clock-review2-cursor.md; CTO 2026-12-21).

1. P2: a free pack (Community / Lite licence) has no paid term to stretch. With no copy of the licence
   clock it starts the clock from the wall clock, as a box with no licence does: it never drops below
   the shipped free tier. The stored licence's pack decides, not only ``SWG_PACK``: a paid licence on a
   Community image still fails closed (UNVERIFIED). A token whose signature does not verify never
   counts as free.
2. P3: a licence in Redis with no copy in the licence folder (a box upgraded to the round-4 volume) is
   written to the folder once, with the same safe write as activation. No re-apply is needed.
3. P3: ``clock_state`` says ``verified``; with no copy readable it never shows the wall clock as the
   licence clock.
4. P4: the reset's path comes from the token when it can (the CLI's own token means ``cli``); otherwise
   the audit row marks it as stated by the client.
"""

from __future__ import annotations

import stat

import pytest

from sidecar.app.licensing import clock_guard, store, verify
from sidecar.app.licensing.schema import LicenseStatus
from sidecar.tests.test_license_x5 import _clock_client
from sidecar.tests.test_w6f_laba12_licence_clock import (  # noqa: F401  (box is a fixture)
    DAY,
    REAL,
    _payload,
    _pem_pair,
    box,
)
from sidecar.tests.test_w6f_laba12_licence_clock_copies import (  # noqa: F401  (copies is a fixture)
    _restart,
    _wipe_every_copy,
    copies,
)

HIGHWATER = "swg:license:clock:highwater"
TOKEN_KEY = "swg:license:active:token"
REASON = "chrony corrected a clock that ran 20 min ahead"
FREE_PACKS = ["community_standard", "community-lite", "community", "lite"]


async def _licence_running(box, copies, *, pack_type: str, expired: bool = False) -> str:  # noqa: F811
    if expired:
        dates = {"issued_at": REAL - 400 * DAY, "expires_at": REAL - 40 * DAY, "grace_until": REAL - 10 * DAY}
    else:
        dates = {"issued_at": REAL - 10 * DAY, "expires_at": REAL + 300 * DAY, "grace_until": REAL + 330 * DAY}
    seats = {} if pack_type == "business" else {"max_users": 25}  # Community Standard: at most 25 seats
    token = box.install(pack_type=pack_type, **seats, **dates)
    store._write_token_file(token)
    await store.resolve_license_context(force_refresh=True)
    for _ in range(3):
        box.clock.run(60)
        await clock_guard.advance_licence_clock()
    return token


async def _every_copy_gone_and_clock_back(box, copies, monkeypatch) -> None:  # noqa: F811
    await _wipe_every_copy(copies)
    box.clock.reboot(wall=REAL - 60 * DAY)
    _restart(monkeypatch)


# --- 1. a free pack never goes "cannot be verified" ------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("image_pack", ["community", "lite", ""])
@pytest.mark.parametrize("pack_type", FREE_PACKS)
async def test_a_free_pack_with_no_copy_left_starts_the_clock_like_a_box_with_no_licence(
    box, copies, monkeypatch, pack_type, image_pack  # noqa: F811
) -> None:
    monkeypatch.setenv("SWG_PACK", image_pack)
    await _licence_running(box, copies, pack_type=pack_type)
    await _every_copy_gone_and_clock_back(box, copies, monkeypatch)

    ctx = await store.resolve_license_context(force_refresh=True)
    assert ctx.status != LicenseStatus.UNVERIFIED, ctx.message
    assert ctx.is_valid
    # The clock starts again from the wall clock, on every copy, as on a box with no licence.
    wall = int(REAL - 60 * DAY)
    assert int(copies.redis.data[HIGHWATER]) >= wall
    assert copies.file.exists() and copies.mongo.mark() >= wall


@pytest.mark.asyncio
@pytest.mark.parametrize("image_pack", ["community", "lite", ""])
async def test_a_paid_licence_still_fails_closed_even_on_a_community_image(
    box, copies, monkeypatch, image_pack  # noqa: F811
) -> None:
    monkeypatch.setenv("SWG_PACK", image_pack)
    await _licence_running(box, copies, pack_type="business", expired=True)
    await _every_copy_gone_and_clock_back(box, copies, monkeypatch)

    ctx = await store.resolve_license_context(force_refresh=True)
    assert ctx.status == LicenseStatus.UNVERIFIED and not ctx.is_valid
    assert HIGHWATER not in copies.redis.data
    assert not copies.file.exists() and copies.mongo.docs == {}


@pytest.mark.asyncio
async def test_a_token_that_does_not_verify_never_counts_as_free(box, copies, monkeypatch) -> None:  # noqa: F811
    """A Redis token claiming a free pack, signed by another key: the clock is not started from it."""
    monkeypatch.setenv("SWG_PACK", "community")
    await _licence_running(box, copies, pack_type="business", expired=True)
    await _every_copy_gone_and_clock_back(box, copies, monkeypatch)
    other_priv, _pub = _pem_pair()
    forged = verify.issue_license_token_for_tests(
        _payload(pack_type="community_standard"), private_key_pem=other_priv, kid="amastan-2026-1"
    )
    copies.redis.data[TOKEN_KEY] = forged
    store._invalidate_cache()

    clock = await clock_guard.advance_licence_clock()
    assert clock.verified is False
    assert HIGHWATER not in copies.redis.data and not copies.file.exists()


# --- 2. an upgraded box gets its licence file without a re-apply ----------------------------------


@pytest.mark.asyncio
async def test_a_licence_only_in_redis_is_written_to_the_licence_folder_once(box, copies, monkeypatch) -> None:  # noqa: F811
    token = box.install(issued_at=REAL - 10 * DAY, expires_at=REAL + 300 * DAY, grace_until=REAL + 330 * DAY)
    token_file = copies.folder / "active.token"
    assert not token_file.exists()  # installed before the round-4 volume: Redis only

    writes: list[str] = []
    real_write = store._write_token_file

    def _counting(tok: str) -> None:
        writes.append(tok)
        real_write(tok)

    monkeypatch.setattr(store, "_write_token_file", _counting)
    assert (await store.resolve_license_context(force_refresh=True)).status == LicenseStatus.ACTIVE
    assert token_file.read_text(encoding="utf-8").strip() == token
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600
    for _ in range(3):
        await store.resolve_license_context(force_refresh=True)
    assert writes == [token]  # once, not on every reading

    # The F-036 promise now holds on an upgraded box: a Redis flush keeps the licence.
    copies.redis.data.pop(TOKEN_KEY)
    store._invalidate_cache()
    assert (await store.resolve_license_context(force_refresh=True)).status == LicenseStatus.ACTIVE


@pytest.mark.asyncio
async def test_a_redis_token_that_does_not_verify_is_not_copied_to_the_folder(box, copies) -> None:  # noqa: F811
    box.install()
    other_priv, _pub = _pem_pair()
    copies.redis.data[TOKEN_KEY] = verify.issue_license_token_for_tests(
        _payload(), private_key_pem=other_priv, kid="amastan-2026-1"
    )
    store._invalidate_cache()
    assert (await store.resolve_license_context(force_refresh=True)).status == LicenseStatus.INVALID
    assert not (copies.folder / "active.token").exists()


# --- 3. clock_state says when it cannot verify ------------------------------------------------------


@pytest.mark.asyncio
async def test_clock_state_says_verified_and_never_shows_the_wall_clock_as_the_licence_clock(
    box, copies, monkeypatch  # noqa: F811
) -> None:
    await _licence_running(box, copies, pack_type="business", expired=True)
    state = await clock_guard.clock_state()
    assert state["verified"] is True and state["licence_clock"] >= REAL

    await _every_copy_gone_and_clock_back(box, copies, monkeypatch)
    state = await clock_guard.clock_state()
    assert state["verified"] is False
    assert state["licence_clock"] is None
    assert state["rolled_back"] is False and state["behind_seconds"] == 0


# --- 4. where the reset came from: the token, else marked as the client's statement ---------------


def _client_as(monkeypatch, user_id: str):
    from sidecar.app import rbac
    from sidecar.app.auth import Identity

    client, kv, audited = _clock_client(monkeypatch, audit_ok=True)
    client.app.dependency_overrides[rbac.get_admin_identity] = lambda: Identity(
        tenant_id="global", user_id=user_id, claims={}, roles=["superadmin"]
    )
    return client, audited


@pytest.mark.parametrize("stated", ["console", "api", None])
def test_the_cli_token_means_cli_whatever_the_body_says(monkeypatch: pytest.MonkeyPatch, stated) -> None:
    client, audited = _client_as(monkeypatch, "swg-admin-cli")
    body = {"reason": REASON} | ({"via": stated} if stated else {})
    r = client.post("/admin/license/clock/reset", json=body)
    assert r.status_code == 200, r.text
    details = audited[0]["details"]
    assert details["via"] == "cli"
    assert "via" not in details["client_stated"]


@pytest.mark.parametrize("stated", ["console", "cli"])
def test_another_token_keeps_the_path_but_marks_it_client_stated(monkeypatch: pytest.MonkeyPatch, stated) -> None:
    client, audited = _client_as(monkeypatch, "root-admin")
    body = {"reason": REASON, "via": stated, "os_user": "alice", "ssh_client": "192.0.2.10"}
    r = client.post("/admin/license/clock/reset", json=body)
    assert r.status_code == 200, r.text
    details = audited[0]["details"]
    assert details["via"] == stated
    assert "via" in details["client_stated"]
    if stated == "cli":
        assert {"os_user", "ssh_client"} <= set(details["client_stated"])
