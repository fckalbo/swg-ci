"""W6F LABA-12 round 6 (security review 3, reports/w6f-laba-clock-review3-cursor.md; CTO 2026-12-21).

1. P2: the free-pack seed reads BOTH stored copies of the licence (Redis and the licence folder). The
   box counts as free only when every present token verifies and is a free pack. A paid token in
   either place, a token that does not verify, a copy that cannot be read, or an error means paid: the
   licence clock is not started from the wall clock and nothing is written (fail closed).
2. P4: the reset's bell row labels carry which fields are the client's own statement
   (``client_stated``), not only ``via``, so a SIEM keyed on labels does not see a bare ``cli``.
"""

from __future__ import annotations

import os
from typing import Any

import pytest

from sidecar.app.licensing import clock_guard, store
from sidecar.tests.test_w6f_laba12_licence_clock import (  # noqa: F401  (box is a fixture)
    DAY,
    REAL,
    box,
)
from sidecar.tests.test_w6f_laba12_licence_clock_copies import (  # noqa: F401  (copies is a fixture)
    _redis_down,
    copies,
)
from sidecar.tests.test_w6f_laba12_round5 import (
    HIGHWATER,
    REASON,
    TOKEN_KEY,
    _client_as,
    _every_copy_gone_and_clock_back,
    _licence_running,
)

FREE = {"pack_type": "community_standard", "max_users": 25}
LIVE = {"issued_at": REAL - 10 * DAY, "expires_at": REAL + 300 * DAY, "grace_until": REAL + 330 * DAY}
EXPIRED = {"issued_at": REAL - 400 * DAY, "expires_at": REAL - 40 * DAY, "grace_until": REAL - 10 * DAY}


def _nothing_written(copies) -> None:  # noqa: F811
    assert HIGHWATER not in copies.redis.data
    assert not copies.file.exists()
    assert copies.mongo.docs == {}


# --- 1. both stored copies of the licence decide free vs paid ---------------------------------------


@pytest.mark.asyncio
async def test_redis_free_with_a_paid_licence_file_is_paid_and_writes_nothing(box, copies, monkeypatch) -> None:  # noqa: F811
    await _licence_running(box, copies, pack_type="community_standard")
    await _every_copy_gone_and_clock_back(box, copies, monkeypatch)
    store._write_token_file(box.mint(pack_type="business", **EXPIRED))  # a paid licence still on disk

    clock = await clock_guard.advance_licence_clock()
    assert clock.verified is False
    _nothing_written(copies)


@pytest.mark.asyncio
async def test_redis_paid_with_a_free_licence_file_is_paid_and_writes_nothing(box, copies, monkeypatch) -> None:  # noqa: F811
    await _licence_running(box, copies, pack_type="business", expired=True)
    await _every_copy_gone_and_clock_back(box, copies, monkeypatch)
    store._write_token_file(box.mint(**FREE, **LIVE))

    clock = await clock_guard.advance_licence_clock()
    assert clock.verified is False
    _nothing_written(copies)


@pytest.mark.asyncio
async def test_both_copies_free_seed_from_the_wall_clock_as_in_round_5(box, copies, monkeypatch) -> None:  # noqa: F811
    await _licence_running(box, copies, pack_type="community_standard")
    await _every_copy_gone_and_clock_back(box, copies, monkeypatch)
    store._write_token_file(box.mint(pack_type="community-lite", max_users=25, **LIVE))  # another free pack

    clock = await clock_guard.advance_licence_clock()
    assert clock.verified is True
    wall = int(REAL - 60 * DAY)
    assert int(copies.redis.data[HIGHWATER]) >= wall
    assert copies.file.exists() and copies.mongo.mark() >= wall


@pytest.mark.asyncio
async def test_redis_that_cannot_be_read_with_a_free_licence_file_is_paid(box, copies, monkeypatch) -> None:  # noqa: F811
    """Redis may hold a paid licence it cannot show right now: the free file alone does not decide."""
    await _licence_running(box, copies, pack_type="business", expired=True)
    await _every_copy_gone_and_clock_back(box, copies, monkeypatch)
    store._write_token_file(box.mint(**FREE, **LIVE))
    _redis_down(copies, monkeypatch)

    clock = await clock_guard.advance_licence_clock()
    assert clock.verified is False
    assert not copies.file.exists() and copies.mongo.docs == {}


@pytest.mark.asyncio
async def test_a_licence_file_that_cannot_be_read_with_redis_free_is_paid(box, copies, monkeypatch) -> None:  # noqa: F811
    if os.geteuid() == 0:
        pytest.skip("root reads a mode-000 file")
    await _licence_running(box, copies, pack_type="community_standard")
    await _every_copy_gone_and_clock_back(box, copies, monkeypatch)
    token_file = copies.folder / "active.token"
    store._write_token_file(box.mint(pack_type="business", **EXPIRED))
    os.chmod(token_file, 0o000)
    try:
        clock = await clock_guard.advance_licence_clock()
    finally:
        os.chmod(token_file, 0o600)
    assert clock.verified is False
    _nothing_written(copies)


@pytest.mark.asyncio
async def test_a_free_token_that_does_not_verify_in_the_file_is_paid(box, copies, monkeypatch) -> None:  # noqa: F811
    from sidecar.app.licensing import verify
    from sidecar.tests.test_w6f_laba12_licence_clock import _payload, _pem_pair

    await _licence_running(box, copies, pack_type="community_standard")
    await _every_copy_gone_and_clock_back(box, copies, monkeypatch)
    other_priv, _pub = _pem_pair()
    store._write_token_file(
        verify.issue_license_token_for_tests(
            _payload(**FREE, **LIVE), private_key_pem=other_priv, kid="amastan-2026-1"
        )
    )
    assert copies.redis.data[TOKEN_KEY]  # Redis still holds the verifying free token

    clock = await clock_guard.advance_licence_clock()
    assert clock.verified is False
    _nothing_written(copies)


# --- 2. the bell labels say what the client stated --------------------------------------------------


def _bell(monkeypatch) -> dict[str, dict[str, Any]]:
    from sidecar.app.notifications import inbox

    opened: dict[str, dict[str, Any]] = {}

    async def _upsert(key: str, **kw: Any) -> None:
        opened[key] = kw

    monkeypatch.setattr(inbox, "upsert_firing", _upsert)
    return opened


def _stated(row: dict[str, Any]) -> set[str]:
    return {f for f in str(row["labels"]["client_stated"]).split(",") if f}


@pytest.mark.parametrize("stated", ["console", "cli"])
def test_the_bell_labels_mark_a_client_stated_path(monkeypatch: pytest.MonkeyPatch, stated) -> None:
    client, audited = _client_as(monkeypatch, "root-admin")
    opened = _bell(monkeypatch)
    body = {"reason": REASON, "via": stated, "os_user": "alice", "ssh_client": "192.0.2.10"}
    r = client.post("/admin/license/clock/reset", json=body)
    assert r.status_code == 200, r.text
    (row,) = opened.values()
    assert row["labels"]["via"] == stated
    assert _stated(row) == set(audited[0]["details"]["client_stated"])
    assert "via" in _stated(row)


def test_the_bell_labels_of_a_cli_token_reset_do_not_mark_the_path(monkeypatch: pytest.MonkeyPatch) -> None:
    client, audited = _client_as(monkeypatch, "swg-admin-cli")
    opened = _bell(monkeypatch)
    body = {"reason": REASON, "via": "console", "os_user": "alice", "ssh_client": "192.0.2.10"}
    r = client.post("/admin/license/clock/reset", json=body)
    assert r.status_code == 200, r.text
    (row,) = opened.values()
    assert row["labels"]["via"] == "cli"
    assert _stated(row) == {"os_user", "ssh_client"}
