"""W6-R round 4 (grok review P3s, CTO verified).

- The verify message for a trail without a usable signing key gives the round-2 guidance ("Restart the
  appliance: on start it adds a missing signing key."), not "add it to the stack .env / run
  stack-dotenv-merge-missing". A key that is set but too short is kept by a restart (round 5: no support action edits secrets).
  The same text reaches every surface that shows it: the verify API (GET /admin/audit/verify issues),
  swg-admin ``show audit --verify``, the inbox item summary and the production Health banner. Never the
  key, never its length.
- Redis down, the refused-enrolment trail limiter is per process: cap // GUNICORN_WORKERS rows plus one
  suppressed row a clock hour in each worker process, in every sidecar container.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from sidecar.app import admin as admin_mod
from sidecar.app import admin_audit_chain, audit_chain
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.notifications import inbox
from sidecar.app.notifications import service as notif_service
from sidecar.app.pilot import store as pilot_store
from sidecar.tests.test_audit_chain_verify_w2 import MemColl, MemMeta, _write

ROOT = Path(__file__).resolve().parents[2]
MIN = audit_chain.SIGNING_KEY_MIN_LENGTH

MISSING_HINT = (
    "Restart the appliance: on start it adds a missing signing key. "
    "(A dev or lab checkout may add AUDIT_CHAIN_SIGNING_KEY to the stack .env.)"
)
# Round 5: no support action can edit secrets, so never promise a support replacement.
SHORT_HINT = (
    f"A key that is set but shorter than {MIN} characters is kept by a restart. Setup makes a long key, so a "
    f"short one means the stack .env was edited by hand: in a dev or lab checkout, put a key of at least {MIN} "
    "characters there and restart; on an appliance, contact Amastan support."
)
ROWS_UNSIGNED = "Rows 1 to 3 are not signed: the appliance has no usable signing key. "
EMPTY_UNSIGNED = (
    "The admin trail has no rows yet and the appliance has no usable signing key: new rows will be "
    "recorded but not signed. "
)
STALE = ("stack-dotenv-merge-missing", "GenerateSecrets", "manually", "System page")

# (configured key, rows, expected first message)
CASES = [
    pytest.param("", 3, ROWS_UNSIGNED + MISSING_HINT, id="missing-rows"),
    pytest.param("   ", 0, EMPTY_UNSIGNED + MISSING_HINT, id="missing-empty"),
    pytest.param("k" * (MIN - 1), 3, ROWS_UNSIGNED + SHORT_HINT, id="short31-rows"),
    pytest.param("q" * 20, 0, EMPTY_UNSIGNED + SHORT_HINT, id="short20-empty"),
]


def _key(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", value)


def _never_the_key(text: str, raw: str) -> None:
    for stale in STALE:
        assert stale not in text, (stale, text)
    if raw.strip():
        assert raw.strip() not in text, text
        assert not re.search(rf"\b{len(raw.strip())}\b", text), text  # never the key's length


async def _trail(monkeypatch: pytest.MonkeyPatch, raw: str, rows: int) -> tuple[MemColl, MemMeta]:
    _key(monkeypatch, raw)
    coll, meta = MemColl(), MemMeta()
    if rows:
        await _write(coll, meta, rows)
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(database_mod, "background_leader", False)
    monkeypatch.setattr(admin_audit_chain, "_checkpoints_coll", lambda: None)
    return coll, meta


# ---------------------------------------------------------------- the message itself


@pytest.mark.asyncio
@pytest.mark.parametrize(("raw", "rows", "expected"), CASES)
async def test_verify_message_gives_the_restart_guidance(
    monkeypatch: pytest.MonkeyPatch, raw: str, rows: int, expected: str
) -> None:
    coll, meta = await _trail(monkeypatch, raw, rows)
    rep = await audit_chain.verify_chain_report(coll, meta_coll=meta)
    assert rep["status"] == "unsigned" and rep["ok"] is False, rep
    assert rep["messages"][0] == expected
    for msg in rep["messages"]:
        _never_the_key(msg, raw)


# ---------------------------------------------------------------- every surface that shows it


@pytest.mark.asyncio
@pytest.mark.parametrize(("raw", "rows", "expected"), CASES)
async def test_verify_api_and_swg_admin_show_the_same_text(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, raw: str, rows: int, expected: str
) -> None:
    await _trail(monkeypatch, raw, rows)
    body = await admin_mod.audit_verify_chain(_principal=None)  # GET /admin/audit/verify
    texts = [i["text"] for i in body["issues"] if isinstance(i, dict) and i.get("reason") == "message"]
    assert texts and texts[0] == expected, body
    assert body["ok"] is False and body["status"] == "unsigned"

    spec = importlib.util.spec_from_file_location("swg_admin_w6r_r4", ROOT / "scripts" / "ops" / "swg-admin.py")
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)
    calls: list[tuple[str, str]] = []

    def _http_json(method, path, **_k):
        calls.append((method, path))
        return 200, json.loads(json.dumps(body, default=str))

    monkeypatch.setattr(cli, "_require_token", lambda roles=None: "test-token")
    monkeypatch.setattr(cli, "_http_json", _http_json)
    capsys.readouterr()
    assert cli.cmd_show_audit(argparse.Namespace(verify=True)) == 0
    out = capsys.readouterr().out
    assert calls == [("GET", "/admin/audit/verify")]
    printed = json.loads(out)
    assert [i["text"] for i in printed["issues"] if i.get("reason") == "message"][0] == expected
    _never_the_key(out, raw)


@pytest.mark.asyncio
@pytest.mark.parametrize(("raw", "rows", "expected"), CASES)
async def test_inbox_summary_shows_the_same_text(
    monkeypatch: pytest.MonkeyPatch, raw: str, rows: int, expected: str
) -> None:
    await _trail(monkeypatch, raw, rows)

    class _Coll:
        database = {"admin_audit": object(), "admin_audit_meta": object()}

    monkeypatch.setattr(database_mod, "mongo_collection", _Coll())
    fired: list[dict] = []

    async def _fire(key, **kwargs):
        fired.append({"key": key, **kwargs})

    async def _resolve(_key):
        return None

    monkeypatch.setattr(inbox, "upsert_firing", _fire)
    monkeypatch.setattr(inbox, "resolve", _resolve)
    await inbox.sync_audit_trail()
    (item,) = [f for f in fired if f.get("name") == "audit.trail_unsigned"]
    assert item["summary"] == expected


@pytest.mark.asyncio
@pytest.mark.parametrize(("raw", "rows", "expected"), CASES)
async def test_production_health_banner_shows_the_same_text(
    monkeypatch: pytest.MonkeyPatch, raw: str, rows: int, expected: str
) -> None:
    await _trail(monkeypatch, raw, rows)
    monkeypatch.setattr(config_mod, "ENVIRONMENT", "production", raising=False)
    monkeypatch.setattr(database_mod, "redis_client", object())
    published: list[tuple[str, dict]] = []

    class _Svc:
        async def publish(self, event_id, **fields):
            published.append((event_id, fields))

    monkeypatch.setattr(notif_service, "get_notification_service", lambda: _Svc())
    await admin_audit_chain.verify_audit_chain_report()
    assert published == [("audit.trail_unsigned", {"active": True, "summary": expected})]


# ---------------------------------------------------------------- refused-enrolment trail, Redis down


async def _slots(n: int) -> list[str | None]:
    out: list[str | None] = []
    for i in range(n):
        got = await pilot_store.refusal_trail_slot(source_ip=f"10.40.{i // 200}.{i % 200}", reason="invalid_code")
        out.append(got["kind"] if got else None)
    return out


@pytest.mark.asyncio
@pytest.mark.parametrize("workers", [1, 2, 6, 64])
async def test_redis_down_bound_is_per_process(monkeypatch: pytest.MonkeyPatch, workers: int) -> None:
    """Each worker process keeps its own count: max(1, cap // workers) rows plus one suppressed row a clock
    hour. A second process (fresh memory) gets the same again, so a container adds at most
    workers x (max(1, cap // workers) + 1) rows an hour while Redis is down, and every sidecar container does.
    """
    cap = pilot_store.ENROLL_REFUSAL_TRAIL_CAP_PER_HOUR
    share = max(1, cap // workers)
    monkeypatch.setattr(database_mod, "redis_client", None)
    monkeypatch.setattr(config_mod, "GUNICORN_WORKERS", workers)
    fixed = datetime(2026, 12, 20, 10, 15, tzinfo=timezone.utc)
    monkeypatch.setattr(pilot_store, "utc_now", lambda: fixed)
    pilot_store._reset_in_process_refusal_trail_for_tests()
    try:
        per_process = []
        for _process in range(2):
            kinds = await _slots(cap + 30)
            per_process.append(kinds)
            pilot_store._reset_in_process_refusal_trail_for_tests()  # the next worker's own memory
        for kinds in per_process:
            assert kinds.count("row") == share, kinds
            assert kinds.count("suppressed") == 1
            assert kinds.index("suppressed") == share  # right after the share
            assert all(k is None for k in kinds[share + 1 :])
        # A container: workers x (share + 1). That is at most cap + workers while workers <= cap; above
        # that the share floors at one row, so it is two rows per worker (64 workers: 128).
        container = workers * (share + 1)
        if workers <= cap:
            assert container <= cap + workers
        else:
            assert container == 2 * workers
    finally:
        pilot_store._reset_in_process_refusal_trail_for_tests()


def test_the_store_comment_states_the_redis_down_bound() -> None:
    text = (ROOT / "sidecar" / "app" / "pilot" / "store.py").read_text(encoding="utf-8")
    start = text.index("# --- W6-R: one admin-trail row per refused enrolment")
    block = text[start : text.index("ENROLL_REFUSAL_TRAIL_CAP_PER_HOUR = 50", start)]
    assert "at most 51 trail rows an hour (1,224 a day)" not in block
    flat = " ".join(line.lstrip("# ").strip() for line in block.splitlines())
    assert "With Redis up" in flat, flat
    assert "cap // GUNICORN_WORKERS rows plus one suppressed row" in flat, flat
    assert "in every sidecar container" in flat, flat
