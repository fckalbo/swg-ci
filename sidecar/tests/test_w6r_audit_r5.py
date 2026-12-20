"""W6-R round 5 (CTO read of round 4): never promise that support can replace a short signing key.

No break-glass support action can edit secrets (appliance-cli/internal/support/actions.go: status,
containers, logs, journal, resources, network, audit, selftest, restart, restart-stack,
change-mgmt-address, change-data-address). The restart half is true: merge_missing.go treats a blank value
as missing and never changes a set one, and Setup makes a long key (32 random bytes, base64). So a short key
means the stack .env was edited by hand: in a dev or lab checkout, put a long key there and restart; on an
appliance, contact Amastan support. Never the key or its length.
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
from sidecar.tests.test_audit_chain_verify_w2 import MemColl, MemMeta, _write

ROOT = Path(__file__).resolve().parents[2]
MIN = audit_chain.SIGNING_KEY_MIN_LENGTH

SHORT = (
    f"A key that is set but shorter than {MIN} characters is kept by a restart. Setup makes a long key, so a "
    f"short one means the stack .env was edited by hand: in a dev or lab checkout, put a key of at least {MIN} "
    "characters there and restart; on an appliance, contact Amastan support."
)
# Round 6: also "put back" / "restore" phrased as a support action (support has no control over secrets).
PROMISE = re.compile(
    r"support (must|can|will) (replace|put|restore)|(ask|contact|tell) support to (replace|put|restore)",
    re.I,
)
SHORT_KEYS = [pytest.param("k" * (MIN - 1), id="len31"), pytest.param("q" * 20, id="len20")]


def _key(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", value)


def _never_the_key(text: str, raw: str) -> None:
    assert raw not in text, text
    assert not re.search(rf"\b{len(raw)}\b", text), text


# ---------------------------------------------------------------- the exact short-key text on each surface


@pytest.mark.asyncio
@pytest.mark.parametrize("raw", SHORT_KEYS)
async def test_verify_message_for_a_short_key(monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
    _key(monkeypatch, raw)
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 3)
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert rep["messages"][0] == "Rows 1 to 3 are not signed: the appliance has no usable signing key. " + SHORT
    for msg in rep["messages"]:
        _never_the_key(msg, raw)


@pytest.mark.parametrize("raw", SHORT_KEYS)
def test_start_line_for_a_short_key(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, raw: str) -> None:
    from sidecar.app import main as app_main

    _key(monkeypatch, raw)
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        app_main._log_audit_signing_key_problem()
    (rec,) = [r for r in caplog.records if r.levelno >= logging.CRITICAL]
    assert rec.getMessage() == (
        f"AUDIT_CHAIN_SIGNING_KEY is shorter than {MIN} characters: admin changes are recorded but not signed, "
        "so nobody can prove they were not edited. " + SHORT
    )
    _never_the_key(rec.getMessage(), raw)


def test_inbox_unsigned_guidance_for_a_short_key() -> None:
    _title, todo = inbox.audit_trail_guidance("unsigned")
    assert todo == (
        "This appliance has no usable signing key. Restart the appliance: on start it adds a missing signing key "
        "by itself. " + SHORT
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("raw", SHORT_KEYS)
async def test_repair_line_for_a_short_key(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, raw: str
) -> None:
    _key(monkeypatch, raw)
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 2)
    monkeypatch.setitem(sys.modules, "app", sidecar_app)
    monkeypatch.setitem(sys.modules, "app.audit_chain", audit_chain)
    monkeypatch.setitem(sys.modules, "app.database", database_mod)
    spec = importlib.util.spec_from_file_location("repair_audit_chain_w6r_r5", ROOT / "scripts/ops/repair-audit-chain.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(database_mod, "init_mongo", AsyncMock())
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)

    async def _no_update(*_a, **_k):
        return None

    coll.update_one = _no_update  # links are intact: nothing to update
    assert await mod.repair(dry_run=False) == 1
    out = capsys.readouterr().out
    (line,) = [ln for ln in out.splitlines() if ln.startswith("Links OK; trail not signed:")]
    assert line == f"Links OK; trail not signed: AUDIT_CHAIN_SIGNING_KEY is shorter than {MIN} characters. " + SHORT
    _never_the_key(out, raw)


# ---------------------------------------------------------------- no surface promises a support replacement


def test_no_surface_promises_support_can_replace_the_key() -> None:
    files = [
        *sorted((ROOT / "sidecar" / "app").rglob("*.py")),
        *sorted((ROOT / "scripts" / "ops").glob("*.py")),
        *sorted((ROOT / "scripts" / "ops").glob("*.sh")),
        *sorted((ROOT / "admin-ui" / "src" / "i18n" / "locales" / "en-US").glob("*.json")),
    ]
    offenders = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        for m in PROMISE.finditer(text):
            offenders.append(f"{path.relative_to(ROOT)}:{text.count(chr(10), 0, m.start()) + 1}")
    assert offenders == [], offenders
