"""W6-R item 1 (founder ruling 2026-12-20, ledger L3141): a box without a usable admin-trail signing key
keeps starting, but it is loud.

- verify: an unsigned trail cannot be verified, so it is never ``ok``; with no usable key an empty trail
  is ``unsigned`` too. Empty with a key stays ``empty`` and ok.
- Health: an "Admin trail signing" row, red (``unhealthy``) without a usable key, saying which case
  (missing, or shorter than 32 characters); green with a key. It never runs verify.
- Inbox: unsigned and key_missing are critical, and fire on an empty trail without a key.
- Start: one CRITICAL line when main loads (gunicorn preloads it once in the master), naming the case.
"""

from __future__ import annotations

import logging
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import admin_audit_chain, audit_chain
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import metrics_api as metrics_mod
from sidecar.app.auth import Identity
from sidecar.app.notifications import inbox
from sidecar.tests.test_audit_chain_verify_w2 import KEY, MemColl, MemMeta, _write

ROOT = Path(__file__).resolve().parents[2]
SHORT_KEY = "s" * (audit_chain.SIGNING_KEY_MIN_LENGTH - 1)


def _key(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", value)


# ---------------------------------------------------------------- which case: missing / too short


@pytest.mark.parametrize(
    ("raw", "problem"),
    [
        ("", "missing"),
        ("   ", "missing"),
        ("x" * 31, "too_short"),
        ("  " + "x" * 31 + "  ", "too_short"),
        ("x" * 32, None),
        (KEY, None),
    ],
)
def test_signing_key_problem_names_the_case(monkeypatch: pytest.MonkeyPatch, raw: str, problem) -> None:
    _key(monkeypatch, raw)
    assert audit_chain.signing_key_problem() == problem
    # The signer and the reported case never disagree.
    assert (audit_chain._signing_key() is None) is (problem is not None)


# ---------------------------------------------------------------- verify


@pytest.mark.asyncio
async def test_an_unsigned_trail_is_never_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    _key(monkeypatch, "")
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 3)
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert rep["status"] == "unsigned"
    assert rep["ok"] is False
    assert any("no usable signing key" in str(m).lower() for m in rep["messages"]), rep["messages"]
    ok, _issues = await audit_chain.verify_chain(coll, meta_coll=meta)
    assert ok is False


@pytest.mark.asyncio
async def test_a_too_short_key_writes_and_reports_an_unsigned_trail(monkeypatch: pytest.MonkeyPatch) -> None:
    _key(monkeypatch, SHORT_KEY)
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 2)
    assert all(r["signing_state"] == "unsigned" and "entry_signature" not in r for r in coll.rows)
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert (rep["status"], rep["ok"]) == ("unsigned", False)


@pytest.mark.asyncio
@pytest.mark.parametrize("raw", ["", "   ", SHORT_KEY])
async def test_an_empty_trail_without_a_usable_key_is_unsigned_not_empty(
    monkeypatch: pytest.MonkeyPatch, raw: str
) -> None:
    _key(monkeypatch, raw)
    rep = await audit_chain.verify_chain_report(MemColl(), meta_coll=MemMeta())
    assert rep["status"] == "unsigned"
    assert rep["ok"] is False
    assert rep["messages"], "a trail that cannot be verified must say why"


@pytest.mark.asyncio
async def test_an_empty_trail_with_a_key_stays_empty_and_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    _key(monkeypatch, KEY)
    rep = await audit_chain.verify_chain_report(MemColl(), meta_coll=MemMeta())
    assert (rep["status"], rep["ok"]) == ("empty", True)


@pytest.mark.asyncio
async def test_a_signed_trail_with_its_key_stays_intact(monkeypatch: pytest.MonkeyPatch) -> None:
    """Nothing may start failing on a box with a key."""
    _key(monkeypatch, KEY)
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 3)
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert (rep["status"], rep["ok"]) == ("intact", True)


@pytest.mark.asyncio
async def test_the_verify_route_answer_says_not_ok_for_an_unsigned_trail(monkeypatch: pytest.MonkeyPatch) -> None:
    """GET /admin/audit/verify takes ok from verify_audit_chain: the Admin UI and swg-admin read it."""
    _key(monkeypatch, "")
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 2)
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(database_mod, "background_leader", False)
    monkeypatch.setattr(admin_audit_chain, "_checkpoints_coll", lambda: None)
    ok, issues = await admin_audit_chain.verify_audit_chain(coll)
    assert ok is False
    assert issues[0] == {"reason": "_status", "status": "unsigned"}


# ---------------------------------------------------------------- Health: "Admin trail signing" row


class _Resp:
    status_code = 200
    text = "ready"


class _FakeClient:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *_a):
        return None

    async def get(self, *_a, **_k):
        return _Resp()


async def _system_health(monkeypatch: pytest.MonkeyPatch) -> dict:
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: _FakeClient())
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(ping=AsyncMock()))
    monkeypatch.setattr(database_mod, "mongo_client", MagicMock(admin=MagicMock(command=AsyncMock())))
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(True, "ok")))
    for probe in ("_system_health_probe_goblin_hop", "_system_health_probe_host_agent"):
        monkeypatch.setattr(metrics_mod, probe, AsyncMock(return_value=("healthy", 1.0, "x")))
    # Cheap: the row reads the configured key only. Verify (which reads every trail row) must not run.
    spies = (AsyncMock(), AsyncMock(), AsyncMock())
    monkeypatch.setattr(audit_chain, "verify_chain_report", spies[0])
    monkeypatch.setattr(admin_audit_chain, "verify_chain_report", spies[1])
    monkeypatch.setattr(admin_audit_chain, "verify_audit_chain_report", spies[2])
    user = Identity(tenant_id="global", user_id="alice", claims={}, roles=["auditor"])
    body = await metrics_mod.dashboard_system_health(user)
    assert all(s.await_count == 0 for s in spies), "system-health must not run verify"
    return body


def _signing_row(body: dict) -> dict:
    rows = [c for c in body["components"] if c.get("id") == "audit_signing"]
    assert len(rows) == 1, [c.get("id") for c in body["components"]]
    return rows[0]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("raw", "reason", "words"),
    [("", "missing", "missing"), ("   ", "missing", "missing"), (SHORT_KEY, "too_short", "shorter than 32 characters")],
)
async def test_health_shows_a_red_trail_signing_row_without_a_usable_key(
    monkeypatch: pytest.MonkeyPatch, raw: str, reason: str, words: str
) -> None:
    _key(monkeypatch, raw)
    body = await _system_health(monkeypatch)
    row = _signing_row(body)
    assert row["name"] == "Admin trail signing"
    assert row["status"] == "unhealthy"  # the Health page's red tone
    assert row["reason"] == reason
    assert words in row["detail"].lower(), row["detail"]
    assert "not signed" in row["detail"].lower(), row["detail"]
    if raw.strip():
        assert raw.strip() not in row["detail"], "never the key itself"
    # The trail's signing is not the data path: it never gates edge_ready.
    assert body["edge_ready"] is True


@pytest.mark.asyncio
async def test_health_trail_signing_row_is_healthy_with_a_key(monkeypatch: pytest.MonkeyPatch) -> None:
    _key(monkeypatch, KEY)
    row = _signing_row(await _system_health(monkeypatch))
    assert row["status"] == "healthy"
    assert row["name"] == "Admin trail signing"
    assert KEY not in str(row)


# ---------------------------------------------------------------- inbox: critical


async def _sync_inbox(monkeypatch: pytest.MonkeyPatch, coll: MemColl, meta: MemMeta) -> tuple[list[dict], list[str]]:
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(database_mod, "background_leader", False)
    monkeypatch.setattr(admin_audit_chain, "_checkpoints_coll", lambda: None)

    class _Coll:
        database = {"admin_audit": object(), "admin_audit_meta": object()}

    monkeypatch.setattr(database_mod, "mongo_collection", _Coll())
    fired: list[dict] = []
    resolved: list[str] = []

    async def _fire(key, **kwargs):
        fired.append({"key": key, **kwargs})

    async def _resolve(key):
        resolved.append(key)

    monkeypatch.setattr(inbox, "upsert_firing", _fire)
    monkeypatch.setattr(inbox, "resolve", _resolve)
    await inbox.sync_audit_trail()
    return fired, resolved


@pytest.mark.asyncio
@pytest.mark.parametrize("rows", [0, 3])
async def test_inbox_unsigned_is_critical_also_on_an_empty_trail(monkeypatch: pytest.MonkeyPatch, rows: int) -> None:
    _key(monkeypatch, "")
    coll, meta = MemColl(), MemMeta()
    if rows:
        await _write(coll, meta, rows)
    fired, _resolved = await _sync_inbox(monkeypatch, coll, meta)
    items = [f for f in fired if f.get("name") == "audit.trail_unsigned"]
    assert len(items) == 1, fired
    assert items[0]["severity"] == "critical"
    assert items[0]["labels"] == {"status": "unsigned"}
    assert items[0]["summary"], "the inbox item carries the verify message"


@pytest.mark.asyncio
async def test_inbox_key_missing_is_critical(monkeypatch: pytest.MonkeyPatch) -> None:
    _key(monkeypatch, KEY)
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 2)
    _key(monkeypatch, "")
    fired, _resolved = await _sync_inbox(monkeypatch, coll, meta)
    items = [f for f in fired if f.get("name") == "audit.trail_key_missing"]
    assert len(items) == 1, fired
    assert items[0]["severity"] == "critical"


@pytest.mark.asyncio
@pytest.mark.parametrize("rows", [0, 3])
async def test_inbox_stays_quiet_with_a_key(monkeypatch: pytest.MonkeyPatch, rows: int) -> None:
    _key(monkeypatch, KEY)
    coll, meta = MemColl(), MemMeta()
    if rows:
        await _write(coll, meta, rows)
    fired, resolved = await _sync_inbox(monkeypatch, coll, meta)
    assert fired == []
    assert {"audit:unsigned", "audit:key_missing"} <= set(resolved)


# ---------------------------------------------------------------- one CRITICAL line at start


@pytest.mark.parametrize(
    ("raw", "words"),
    [("", "missing"), ("   ", "missing"), (SHORT_KEY, "shorter than 32 characters")],
)
def test_start_logs_one_critical_line_naming_the_case(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, raw: str, words: str
) -> None:
    from sidecar.app import main as app_main

    _key(monkeypatch, raw)
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        app_main._log_audit_signing_key_problem()
    critical = [r for r in caplog.records if r.levelno >= logging.CRITICAL]
    assert len(critical) == 1, [r.getMessage() for r in caplog.records]
    msg = critical[0].getMessage()
    assert words in msg, msg
    assert "AUDIT_CHAIN_SIGNING_KEY" in msg and "not signed" in msg, msg
    if raw.strip():
        assert raw.strip() not in msg, "never the key itself"


def test_start_says_nothing_with_a_key(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    from sidecar.app import main as app_main

    _key(monkeypatch, KEY)
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        app_main._log_audit_signing_key_problem()
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


def test_the_start_line_runs_when_main_loads_not_in_the_lifespan() -> None:
    """Module level in main.py: gunicorn preloads it in the master, so one line per sidecar, not per worker."""
    main_src = (ROOT / "sidecar" / "app" / "main.py").read_text(encoding="utf-8")
    assert "\n_log_audit_signing_key_problem()\n" in main_src
    assert "_log_audit_signing_key_problem" not in main_src.split("async def lifespan", 1)[1]
    assert "preload_app = True" in (ROOT / "sidecar" / "gunicorn_conf.py").read_text(encoding="utf-8")
