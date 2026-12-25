"""LABA-04 bell copy x W8 role-scoped inbox (merge of programme/r1.1.0 into W6F-LABA-SIGNIN).

The bell's last good copy (``stale_read.read_inbox``) is kept per scope, person and snooze view: a
database outage never shows a soc_analyst or helpdesk the rows an admin saw, nor one person's read
marks to another. The read itself goes through the W8 scope (``categories``, ``user_id``,
``include_snoozed``) and never syncs Alertmanager (GET is read-only; the background loop syncs).
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from sidecar.app import stale_read
from sidecar.app.auth import Identity
from sidecar.app.notifications import inbox as inbox_mod

ADMIN_ROWS = {
    "items": [{"id": "evt:system.backup_failed", "category": "system", "state": "open", "severity": "critical"}],
    "counts": {"critical": 1},
    "available": True,
}
SOC = ["dlp", "security"]


def _who(user: str, roles: list[str]) -> Identity:
    return Identity(tenant_id="default", user_id=user, claims={}, roles=roles)


@pytest.fixture
def bell(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setenv(stale_read.DIR_ENV, str(tmp_path / "stale"))
    monkeypatch.setattr(stale_read, "_process_memo", {}, raising=False)
    monkeypatch.setattr(stale_read, "INBOX_READ_SECONDS", 0.3, raising=False)
    monkeypatch.setattr(inbox_mod, "sync_if_due", AsyncMock(side_effect=AssertionError("GET must not sync")))
    read = AsyncMock(return_value=dict(ADMIN_ROWS))
    monkeypatch.setattr(inbox_mod, "list_items", read)
    return read


async def _down(bell: AsyncMock) -> None:
    bell.side_effect = RuntimeError("mongo stopped")


@pytest.mark.asyncio
async def test_read_goes_through_the_role_scope_and_does_not_sync(bell) -> None:
    body = await stale_read.read_inbox(
        ["open"], _who("sara", ["soc_analyst"]), categories=SOC, user_id="sara", include_snoozed=True
    )
    bell.assert_awaited_once_with(states=["open"], categories=SOC, hidden=(), user_id="sara", include_snoozed=True)
    assert body["scope"] == SOC
    inbox_mod.sync_if_due.assert_not_awaited()


@pytest.mark.asyncio
async def test_an_admin_copy_never_reaches_a_narrower_role(bell) -> None:
    admin = await stale_read.read_inbox(
        ["open"], _who("karim", ["admin"]), categories=None, user_id="karim", include_snoozed=False
    )
    assert admin["scope"] == "all"
    await _down(bell)
    for user, roles, cats in (("sara", ["soc_analyst"], SOC), ("hamid", ["helpdesk"], ["devices"])):
        with pytest.raises(HTTPException) as exc:
            await stale_read.read_inbox(["open"], _who(user, roles), categories=cats, user_id=user, include_snoozed=False)
        assert exc.value.status_code == 503, (user, exc.value.detail)


@pytest.mark.asyncio
async def test_a_copy_is_personal_and_per_snooze_view(bell) -> None:
    await stale_read.read_inbox(["open"], _who("karim", ["admin"]), categories=None, user_id="karim", include_snoozed=False)
    await _down(bell)
    # Same scope, another person: their read marks differ, so no copy.
    with pytest.raises(HTTPException) as other:
        await stale_read.read_inbox(["open"], _who("leila", ["auditor"]), categories=None, user_id="leila", include_snoozed=False)
    assert other.value.status_code == 503
    # Same person, the snoozed rows asked for: not the copy made without them.
    with pytest.raises(HTTPException) as snoozed:
        await stale_read.read_inbox(["open"], _who("karim", ["admin"]), categories=None, user_id="karim", include_snoozed=True)
    assert snoozed.value.status_code == 503
    # Same person, same view: the last good copy, marked stale, still scoped.
    mine = await stale_read.read_inbox(["open"], _who("karim", ["admin"]), categories=None, user_id="karim", include_snoozed=False)
    assert mine["items"] == ADMIN_ROWS["items"] and mine["scope"] == "all" and mine.get("stale_since")


@pytest.mark.asyncio
async def test_the_user_id_is_not_part_of_the_copy_file_name(bell, tmp_path: Path) -> None:
    folder = tmp_path / "stale"
    folder.mkdir(mode=0o700)
    await stale_read.read_inbox(
        ["open"], _who("karim@corp.example", ["admin"]), categories=None, user_id="karim@corp.example", include_snoozed=False
    )
    names = [p.name for p in folder.iterdir()]
    assert names and all("karim" not in n for n in names), names


# --- review3 (2026-12-21): empty id, size, age, forget_user, scope on load ---------------------


def _files(tmp_path: Path) -> list[str]:
    folder = tmp_path / "stale"
    return sorted(p.name for p in folder.iterdir()) if folder.exists() else []


async def _read(user: str, cats: list[str] | None = None, roles: list[str] | None = None) -> dict:
    return await stale_read.read_inbox(
        ["open"], _who(user, roles or ["admin"]), categories=cats, user_id=user, include_snoozed=False
    )


@pytest.mark.asyncio
async def test_no_user_id_never_saves_or_loads_a_copy(bell, tmp_path: Path) -> None:
    """Two sessions without a user id would share one copy: answer fresh or 503, never a copy."""
    fresh = await _read("")
    assert fresh["items"] == ADMIN_ROWS["items"]
    assert not stale_read._memo("copies") and not _files(tmp_path)
    await _down(bell)
    with pytest.raises(HTTPException) as exc:
        await _read("")
    assert exc.value.status_code == 503


@pytest.mark.asyncio
async def test_an_oversize_list_is_answered_but_not_kept(bell, tmp_path: Path) -> None:
    big = {
        "items": [{"id": f"evt:{i}", "category": "system", "summary": "x" * 8192} for i in range(300)],
        "counts": {"warning": 300},
        "available": True,
    }
    bell.return_value = big
    fresh = await _read("karim")
    assert len(fresh["items"]) == 300
    assert not stale_read._memo("copies") and not _files(tmp_path)
    await _down(bell)
    with pytest.raises(HTTPException) as exc:
        await _read("karim")
    assert exc.value.status_code == 503


@pytest.mark.asyncio
async def test_a_copy_older_than_the_lease_window_is_refused_and_deleted(
    bell, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = [10_000.0]
    monkeypatch.setattr(stale_read, "_now", lambda: clock[0])
    await _read("karim")
    assert len(_files(tmp_path)) == 1
    clock[0] += stale_read.STALE_READ_MAX_SECONDS + 1
    # Another person's fresh read sweeps the old copy off the disk.
    await _read("leila", roles=["auditor"])
    assert len(_files(tmp_path)) == 1 and len(stale_read._memo("copies")) == 1
    await _down(bell)
    with pytest.raises(HTTPException) as exc:
        await _read("karim")
    assert exc.value.status_code == 503
    # Leila's copy is young enough; once it ages out it is refused and deleted on load too.
    assert (await _read("leila", roles=["auditor"])).get("stale_since")
    clock[0] += stale_read.STALE_READ_MAX_SECONDS + 1
    with pytest.raises(HTTPException):
        await _read("leila", roles=["auditor"])
    assert not _files(tmp_path) and not stale_read._memo("copies")


@pytest.mark.asyncio
async def test_forget_user_deletes_that_persons_copies(bell, tmp_path: Path) -> None:
    await _read("karim")
    await _read("leila", roles=["auditor"])
    assert len(_files(tmp_path)) == 2
    stale_read.forget_user("karim")
    assert len(_files(tmp_path)) == 1 and len(stale_read._memo("copies")) == 1
    await _down(bell)
    with pytest.raises(HTTPException) as exc:
        await _read("karim")
    assert exc.value.status_code == 503
    assert (await _read("leila", roles=["auditor"])).get("stale_since")


@pytest.mark.asyncio
async def test_a_copy_whose_scope_differs_from_the_request_is_refused(bell, tmp_path: Path) -> None:
    await _read("sara", cats=SOC, roles=["soc_analyst"])
    # A copy under this key that says another scope (tampered, or written by an older build).
    for item in stale_read._memo("copies").values():
        item["body"]["scope"] = "all"
    for name in _files(tmp_path):
        kept = stale_read._read(name)
        kept["body"]["scope"] = "all"
        stale_read._write(name, kept)
    await _down(bell)
    with pytest.raises(HTTPException) as exc:
        await _read("sara", cats=SOC, roles=["soc_analyst"])
    assert exc.value.status_code == 503
