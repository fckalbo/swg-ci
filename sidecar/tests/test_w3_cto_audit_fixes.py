"""CTO Wave 3 self-audit fixes (reports/w3-cto-self-audit.md).

1. Every CSV export neutralises spreadsheet formulas (audit trail, logs, reports; Activity already did).
2. Audit trail paging / search: bounded batches by ``seq`` (never the whole collection), exact filters in
   the Mongo query, and a match older than the newest ``limit * 8`` rows is still found.
3. Reissue-recovery attempt limit fails closed (503) when the counter cannot be read or written.
"""

from __future__ import annotations

import csv
import io
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_audit_chain
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import redis_rate_limit as rrl_mod
from sidecar.app.csv_safe import csv_formula_safe, csv_safe_row
from sidecar.app.reporting import generators
from sidecar.tests.fake_admin_users import account, cookie_header, login, session_env
from sidecar.tests.test_audit_chain_verify_w2 import MemColl
from sidecar.tests.test_reissue_recovery_attempt_limit import _enable_same_step, _seed_two_step_off


# ---------- 1. CSV formula neutralisation ----------


@pytest.mark.parametrize(
    "cell",
    ["=HYPERLINK(\"http://x\")", "+1+1", "-2+3", "@SUM(A1)", "\t=1", " =1", "\u200b=1", "\ufeff@x"],
)
def test_formula_cells_get_a_leading_quote(cell: str) -> None:
    assert csv_formula_safe(cell) == "'" + cell


@pytest.mark.parametrize("cell", ["alice", "evil.example", "2026-12-01T10:00:00Z", '{"a": 1}', ""])
def test_plain_cells_unchanged(cell: str) -> None:
    assert csv_formula_safe(cell) == cell


def test_numbers_stay_numbers() -> None:
    assert csv_safe_row([-5, 3.5, 0, True]) == ["-5", "3.5", "0", "True"]


def test_audit_csv_row_is_neutralised() -> None:
    row = {
        "seq": 1,
        "timestamp": "2026-12-01T10:00:00Z",
        "user_id": "=cmd|' /C calc'!A0",
        "action": "blocklist_add",
        "details": {"domain": "@evil", "source_ip": "203.0.113.9"},
    }
    cells = csv_safe_row(admin_audit_chain.audit_entry_csv_row(row))
    assert cells[1].startswith("'=")
    assert cells[3].startswith("'@")


def test_report_csv_is_neutralised() -> None:
    out = generators._csv_rows(["user", "count"], [["=1+1", 2], ["bob", -3]])
    rows = list(csv.reader(io.StringIO(out)))
    assert rows[2] == ["'=1+1", "2"]
    assert rows[3] == ["bob", "-3"]


def test_every_csv_writer_in_the_sidecar_uses_the_helper() -> None:
    """Every ``.writerow(x)`` in sidecar/app: x is ``csv_safe_row(...)``, a list of string literals
    (a fixed header), an empty list, or an UPPER_CASE header constant. A new export that writes
    data rows without the helper fails here."""
    import ast

    root = Path(__file__).resolve().parents[1] / "app"
    offenders = []
    for p in root.rglob("*.py"):
        text = p.read_text(encoding="utf-8")
        if ".writerow(" not in text:
            continue
        for node in ast.walk(ast.parse(text)):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "writerow" and node.args):
                continue
            arg = node.args[0]
            ok = (
                (isinstance(arg, ast.Call) and getattr(arg.func, "id", "") == "csv_safe_row")
                or (isinstance(arg, (ast.List, ast.Tuple))
                    and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in arg.elts))
                or (isinstance(arg, ast.Name) and arg.id.isupper())
            )
            if not ok:
                offenders.append(f"{p.relative_to(root)}:{node.lineno}")
    assert offenders == [], offenders


# ---------- 2. Audit trail paging and search ----------


class SpyColl(MemColl):
    """MemColl that records every query and every to_list length."""

    def __init__(self) -> None:
        super().__init__()
        self.queries: list[dict] = []
        self.lengths: list[int | None] = []

    def find(self, query=None, *a, **k):
        self.queries.append(dict(query or {}))
        cur = super().find(query, *a, **k)
        spy = self
        orig = cur.to_list

        async def to_list(length=None):
            spy.lengths.append(length)
            return await orig(length=length)

        cur.to_list = to_list
        return cur


def _rows(n: int, *, old_target_at: int | None = None) -> list[dict]:
    out = []
    for i in range(1, n + 1):
        details = {"domain": f"site-{i}.example"}
        if old_target_at == i:
            details = {"domain": "needle-old.example"}
        out.append({"seq": i, "user_id": "alice" if i % 2 else "bob", "action": "blocklist_add",
                    "tenant_id": "global", "details": details})
    return out


@pytest.mark.asyncio
async def test_after_seq_paging_reads_bounded_batches_not_the_whole_trail() -> None:
    coll = SpyColl()
    coll.rows = _rows(2600)
    page = await admin_audit_chain.list_audit_entries(coll, after_seq=100, limit=200)
    assert [r["seq"] for r in page] == list(range(101, 301))
    assert None not in coll.lengths, "a to_list(length=None) read the whole collection"
    assert max(coll.lengths) <= admin_audit_chain.AUDIT_SCAN_BATCH
    assert all(q.get("seq") for q in coll.queries), "seq bound must be in the Mongo query"


@pytest.mark.asyncio
async def test_target_search_finds_a_match_older_than_limit_times_eight() -> None:
    coll = SpyColl()
    coll.rows = _rows(5000, old_target_at=3)
    found = await admin_audit_chain.list_audit_entries(coll, limit=200, target="needle-old")
    assert [r["seq"] for r in found] == [3]
    assert None not in coll.lengths


@pytest.mark.asyncio
async def test_exact_filters_go_to_mongo() -> None:
    coll = SpyColl()
    coll.rows = _rows(50)
    out = await admin_audit_chain.list_audit_entries(
        coll, limit=10, action="blocklist_add", admin="bob", tenant_id_filter="global"
    )
    assert out and all(r["user_id"] == "bob" for r in out)
    assert coll.queries[0] == {"tenant_id": "global", "action": "blocklist_add", "user_id": "bob"}
    assert [r["seq"] for r in out] == [50, 48, 46, 44, 42, 40, 38, 36, 34, 32]


# ---------- 3. Reissue-recovery attempt limit fails closed ----------


def _must_reissue(monkeypatch, tmp_path):
    monkeypatch.setenv("REISSUE_RECOVERY_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("REISSUE_RECOVERY_WINDOW_SECONDS", "900")
    _seed_two_step_off(monkeypatch)
    session_env(monkeypatch, tmp_path, [account("freshsa", ["superadmin"])])


def _drop_pending(redis) -> None:
    for k in list(getattr(redis, "kv", {})):
        if "pending_recovery" in str(k):
            del redis.kv[k]


def test_reissue_refused_when_attempt_counter_unreadable(monkeypatch, tmp_path: Path) -> None:
    _must_reissue(monkeypatch, tmp_path)
    with TestClient(app_main.app) as client:
        st, sid = login(client, "freshsa")
        assert st == 200 and sid
        _codes, secret = _enable_same_step(client, sid)
        redis = database_mod.redis_client
        _drop_pending(redis)
        orig_get = redis.get

        async def broken_get(key):
            if "reissue_recovery_fail" in str(key):
                raise ConnectionError("redis down")
            return await orig_get(key)

        monkeypatch.setattr(redis, "get", broken_get)
        for code in ("000000", "111111"):
            r = client.post("/admin/console-security/reissue-recovery", json={"totp_code": code},
                            headers=cookie_header(sid))
            assert r.status_code == 503, r.text
        # Even the right code is refused while the counter cannot be read (no silent zero).
        from sidecar.app.totp_auth import totp_at

        r = client.post("/admin/console-security/reissue-recovery", json={"totp_code": totp_at(secret)},
                        headers=cookie_header(sid))
        assert r.status_code == 503, r.text


def test_reissue_refused_when_attempt_counter_cannot_count_a_failure(monkeypatch, tmp_path: Path) -> None:
    _must_reissue(monkeypatch, tmp_path)
    with TestClient(app_main.app) as client:
        st, sid = login(client, "freshsa")
        assert st == 200 and sid
        _enable_same_step(client, sid)
        _drop_pending(database_mod.redis_client)

        async def broken_count(*_a, **_k):
            raise ConnectionError("redis down")

        monkeypatch.setattr(rrl_mod, "redis_rate_limit_count", broken_count)
        r = client.post("/admin/console-security/reissue-recovery", json={"totp_code": "000000"},
                        headers=cookie_header(sid))
        assert r.status_code == 503, r.text
