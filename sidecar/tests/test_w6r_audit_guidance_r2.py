"""W6-R round 2 (CTO read of 74f130f9): the signing-key guidance names a control that exists.

There is no restart control on the console's System page (no restart/reboot route in the sidecar, no button in
admin-ui/src/features/system, no Restart option in the appliance console). What is true: amastan-stack.service runs
amastan-stack-up at boot, whose stack prepare merges missing generated secrets
(scripts/appliance/stack-prepare/lib-stack-prepare.sh prep_merge_missing_secrets): a missing or empty
AUDIT_CHAIN_SIGNING_KEY is added, a set one is never changed. So: "Restart the appliance: on start it adds a missing
signing key by itself"; a key shorter than 32 characters is kept by a restart (round 5: replaced in the stack .env, never by a
support action).

Also: scripts/ops/repair-audit-chain.py still exits 1 on an unsigned trail (unsigned is not ok), but says in a
line of its own that the links are fine and only the signature is missing.
"""

from __future__ import annotations

import importlib.util
import logging
import re
import sys
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

import sidecar.app as sidecar_app
from sidecar.app import audit_chain
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.notifications import inbox
from sidecar.tests.test_audit_chain_verify_w2 import KEY, MemColl, MemMeta, _write

ROOT = Path(__file__).resolve().parents[2]
SHORT_KEY = "s" * (audit_chain.SIGNING_KEY_MIN_LENGTH - 1)
RESTART_ADDS = "restart the appliance: on start it adds a missing signing key by itself"


# ---------------------------------------------------------------- no console button, anywhere in the sidecar


def test_no_sidecar_string_sends_the_operator_to_a_system_page_restart() -> None:
    offenders = []
    for path in sorted((ROOT / "sidecar" / "app").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(r"System page", text):
            near = text[max(0, m.start() - 200) : m.end() + 200].lower()
            if "restart" in near:
                offenders.append(f"{path.relative_to(ROOT)}:{text.count(chr(10), 0, m.start()) + 1}")
    assert offenders == [], offenders


# Round 6: key_missing no longer offers a restart as the fix (it adds a new key; pinned in test_w6r_audit_r6).
@pytest.mark.parametrize("status", ["unsigned"])
def test_inbox_guidance_for_a_missing_key_says_restart_the_appliance(status: str) -> None:
    _title, todo = inbox.audit_trail_guidance(status)
    assert RESTART_ADDS in todo.lower(), todo
    assert "system page" not in todo.lower(), todo


def test_inbox_unsigned_guidance_covers_a_too_short_key() -> None:
    _title, todo = inbox.audit_trail_guidance("unsigned")
    assert "32 characters" in todo and "support" in todo.lower(), todo


def test_inbox_key_missing_guidance_says_the_lost_key_rows_stay_unchecked() -> None:
    """A restart adds a NEW key: rows signed with the lost one can then not be checked. Say so."""
    _title, todo = inbox.audit_trail_guidance("key_missing")
    assert "original key" in todo.lower() and "stay unverifiable" in todo.lower(), todo


def test_inbox_other_key_guidance_does_not_promise_a_restart_fixes_it() -> None:
    _title, todo = inbox.audit_trail_guidance("other_key")
    low = todo.lower()
    assert "system page" not in low, todo
    assert "adds a missing signing key" not in low, todo
    assert "is not the one that signed the trail" in low and "support" in low, todo


@pytest.mark.parametrize(
    ("raw", "words"),
    [
        ("", RESTART_ADDS),
        ("   ", RESTART_ADDS),
        # Round 5: a restart keeps a short key and support cannot edit secrets (no such support action).
        (SHORT_KEY, "a key that is set but shorter than 32 characters is kept by a restart"),
    ],
)
def test_start_line_names_the_real_fix(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, raw: str, words: str
) -> None:
    from sidecar.app import main as app_main

    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", raw)
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        app_main._log_audit_signing_key_problem()
    (rec,) = [r for r in caplog.records if r.levelno >= logging.CRITICAL]
    msg = rec.getMessage()
    assert words in msg.lower(), msg
    assert "system page" not in msg.lower() and "services" not in msg.lower(), msg
    if raw.strip():
        assert "contact amastan support" in msg.lower() and "support must replace" not in msg.lower(), msg
    # CTO (W6-R): a release image has no shell and the SSH gate refuses stack-restart, so the start line
    # never names a shell command (same rule as the :8443 certificate advice).
    assert "amastan-priv" not in msg and "stack-restart" not in msg and "from a shell" not in msg, msg
    if raw.strip():
        assert raw.strip() not in msg


# ---------------------------------------------------------------- repair-audit-chain.py


class _RepairColl(MemColl):
    async def update_one(self, filt: dict, upd: dict, **_k) -> None:
        for row in self.rows:
            if row.get("_id") == filt.get("_id"):
                row.update(upd.get("$set") or {})


def _load_repair_script(monkeypatch: pytest.MonkeyPatch):
    """The script imports ``app.*`` (container layout): point that at this sidecar package."""
    monkeypatch.setitem(sys.modules, "app", sidecar_app)
    monkeypatch.setitem(sys.modules, "app.audit_chain", audit_chain)
    monkeypatch.setitem(sys.modules, "app.database", database_mod)
    path = ROOT / "scripts" / "ops" / "repair-audit-chain.py"
    spec = importlib.util.spec_from_file_location("repair_audit_chain_w6r", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


async def _repair(monkeypatch: pytest.MonkeyPatch, coll: MemColl, meta: MemMeta) -> int:
    mod = _load_repair_script(monkeypatch)
    monkeypatch.setattr(database_mod, "init_mongo", AsyncMock())
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    return await mod.repair(dry_run=False)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("raw", "words"),
    [
        ("", "no usable audit_chain_signing_key (restart the appliance to add a missing key)"),
        (SHORT_KEY, "shorter than 32 characters"),
    ],
)
async def test_repair_says_links_ok_but_not_signed_and_still_fails(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, raw: str, words: str
) -> None:
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", raw)
    coll, meta = _RepairColl(), MemMeta()
    await _write(coll, meta, 3)
    coll.rows[1]["entry_hash"] = "0" * 64  # a broken link the repair fixes
    rc = await _repair(monkeypatch, coll, meta)
    out = capsys.readouterr().out
    assert rc == 1, out  # unsigned is not ok (ruling L3141)
    lines = [ln for ln in out.splitlines() if ln.startswith("Links OK; trail not signed:")]
    assert len(lines) == 1, out
    assert words in lines[0].lower(), lines[0]
    assert "OK: audit chain repaired" not in out


@pytest.mark.asyncio
async def test_repair_of_a_signed_trail_passes_without_the_unsigned_line(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    coll, meta = _RepairColl(), MemMeta()
    await _write(coll, meta, 3)
    rc = await _repair(monkeypatch, coll, meta)
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "OK: audit chain repaired" in out
    assert "not signed" not in out


@pytest.mark.asyncio
async def test_repair_of_a_broken_signed_trail_fails_without_claiming_links_ok(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    coll, meta = _RepairColl(), MemMeta()
    await _write(coll, meta, 3)
    coll.rows[1]["details"] = {"edited": True}  # rehash makes the links fine; the signature then fails
    rc = await _repair(monkeypatch, coll, meta)
    out = capsys.readouterr().out
    assert rc == 1, out
    assert "Links OK" not in out and "not signed" not in out


# ---------------------------------------------------------------- round 3: key_missing line; no-op on a sound trail

KEY_MISSING_LINE = "Links OK; signing key missing:"


@pytest.mark.asyncio
@pytest.mark.parametrize("break_link", [False, True])
async def test_repair_says_links_ok_but_key_missing_and_still_fails(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, break_link: bool
) -> None:
    """Signing had begun, then the key went: the links can be sound while no signature can be checked."""
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    coll, meta = _RepairColl(), MemMeta()
    await _write(coll, meta, 3)
    if break_link:
        coll.rows[1]["entry_hash"] = "0" * 64  # a broken link the repair fixes
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
    rc = await _repair(monkeypatch, coll, meta)
    out = capsys.readouterr().out
    assert rc == 1, out  # key_missing is not ok
    lines = [ln for ln in out.splitlines() if ln.startswith(KEY_MISSING_LINE)]
    assert len(lines) == 1, out
    low = lines[0].lower()
    assert "cannot be checked until the original key is put back" in low, lines[0]
    assert "a restart adds a new key" in low and "stay unverifiable" in low, lines[0]
    assert "Links OK; trail not signed" not in out
    assert "OK: audit chain repaired" not in out


@pytest.mark.asyncio
async def test_repair_never_says_links_ok_next_to_a_link_issue(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """Fail-safe: a key_missing / unsigned status that still lists a link issue gets no "Links OK" line."""
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
    coll, meta = _RepairColl(), MemMeta()
    await _write(coll, meta, 2)
    mod = _load_repair_script(monkeypatch)
    monkeypatch.setattr(database_mod, "init_mongo", AsyncMock())
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    for status in ("key_missing", "unsigned"):
        report = {
            "ok": False,
            "status": status,
            "issues": [{"seq": 1, "reason": "signing_key_unavailable"}, {"seq": 2, "reason": "prev_hash_mismatch"}],
        }
        monkeypatch.setattr(mod, "verify_chain_report", AsyncMock(return_value=report))
        rc = await mod.repair(dry_run=False)
        out = capsys.readouterr().out
        assert rc == 1, (status, out)
        assert "Links OK" not in out, (status, out)


class _CountingRepairColl(_RepairColl):
    def __init__(self) -> None:
        super().__init__()
        self.updates = 0

    async def update_one(self, filt: dict, upd: dict, **_k) -> None:
        self.updates += 1
        await super().update_one(filt, upd, **_k)


@pytest.mark.asyncio
async def test_repair_of_a_sound_signed_post_w2g_trail_changes_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """Rows carry signing_state + signing_key_id + entry_signature (W2-G on): 0 updates, bytes unchanged."""
    import copy

    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    coll, meta = _CountingRepairColl(), MemMeta()
    await _write(coll, meta, 4)
    for row in coll.rows:
        assert row["signing_state"] == "signed" and row["signing_key_id"] and row["entry_signature"], row
    before = copy.deepcopy(coll.rows)
    rc = await _repair(monkeypatch, coll, meta)
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "updated=0" in out, out
    assert coll.updates == 0, out
    assert len(coll.rows) == len(before)
    for old, new in zip(before, coll.rows):
        for field in ("entry_hash", "entry_signature", "prev_hash", "signing_state", "signing_key_id"):
            assert new[field] == old[field] and type(new[field]) is type(old[field]), (old["seq"], field)
        assert new == old, old["seq"]
