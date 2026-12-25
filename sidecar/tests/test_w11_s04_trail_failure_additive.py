"""W11 slice 4 round 2a: the ``guarded_admin_change`` addition is additive only (CTO ruling, 25 Dec).

``admin_audit_chain.TrailedHTTPException`` is an ``HTTPException`` with a keyword-only ``trail_failure`` that holds
``outcome`` and ``error`` and nothing else. Only when ``perform`` raises that subclass does the failed row gain a
nested ``failure``: ``{**started_details, "state": "failed", "failure": {...}}``. Golden dicts pin every other
row as it was: a plain ``HTTPException``, any other exception, the started and the completed rows. A static check
keeps the subclass raised from ``identity/rules.py`` only, so no existing caller changed.
"""

from __future__ import annotations

import asyncio
import importlib
import re
from pathlib import Path

import pytest
from fastapi import HTTPException

from sidecar.app import admin_audit_chain
from sidecar.app import database as database_mod
from sidecar.tests.test_admin_audit_rbac import _FakeAuditColl, _FakeMetaColl

APP = Path(__file__).resolve().parents[1] / "app"
STARTED = {"rule_id": "ir_0000000000000001", "scope": "person", "verdict": "block", "reason": "golden"}


class _Recorder:
    def __init__(self) -> None:
        self.rows: list[dict] = []

    async def record(self, _request, *, user_id, tenant_id, action, details):
        self.rows.append({"user_id": user_id, "tenant_id": tenant_id, "action": action, "details": dict(details)})
        return {"seq": len(self.rows)}


@pytest.fixture
def rec(monkeypatch: pytest.MonkeyPatch) -> _Recorder:
    r = _Recorder()
    monkeypatch.setattr(admin_audit_chain, "record_admin_change", r.record)
    return r


def _run(perform, completed_details=None):
    return asyncio.run(
        admin_audit_chain.guarded_admin_change(
            None,
            user_id="u-1",
            tenant_id="global",
            action="golden.action",
            started_details=dict(STARTED),
            perform=perform,
            completed_details=completed_details,
        )
    )


def _trailed():
    return importlib.import_module("sidecar.app.admin_audit_chain").TrailedHTTPException


# --- golden rows: unchanged ---------------------------------------------------------------------------------


def test_a_plain_http_exception_row_is_unchanged(rec: _Recorder) -> None:
    async def perform():
        raise HTTPException(status_code=409, detail={"code": "x"})

    with pytest.raises(HTTPException) as caught:
        _run(perform)
    assert type(caught.value) is HTTPException and caught.value.status_code == 409
    assert [r["details"] for r in rec.rows] == [
        {**STARTED, "state": "started"},
        {**STARTED, "state": "failed"},
    ]
    assert rec.rows[1]["details"] == {
        "rule_id": "ir_0000000000000001",
        "scope": "person",
        "verdict": "block",
        "reason": "golden",
        "state": "failed",
    }


def test_any_other_exception_row_is_unchanged(rec: _Recorder) -> None:
    async def perform():
        raise KeyError("boom")

    with pytest.raises(KeyError):
        _run(perform)
    assert rec.rows[1]["details"] == {**STARTED, "state": "failed", "error": "KeyError"}
    assert list(rec.rows[1]["details"]) == ["rule_id", "scope", "verdict", "reason", "state", "error"]


def test_the_started_and_completed_rows_are_unchanged(rec: _Recorder) -> None:
    async def perform():
        return {"rev": 7}

    assert _run(perform, completed_details=lambda r: {"rev": r["rev"]}) == {"rev": 7}
    assert [r["details"] for r in rec.rows] == [
        {**STARTED, "state": "started"},
        {**STARTED, "rev": 7, "state": "completed"},
    ]
    assert all("failure" not in r["details"] for r in rec.rows)


# --- the subclass ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "failure",
    [
        {"outcome": "not_found_at_check", "error": "TimeoutError"},
        {"outcome": "unknown", "error": "AutoReconnect"},
        {"outcome": "unknown", "error": None},
    ],
)
def test_the_subclass_adds_failure_and_nothing_else(rec: _Recorder, failure: dict) -> None:
    trailed = _trailed()
    exc = trailed(status_code=503, detail={"code": "store_timeout"}, trail_failure=dict(failure))

    async def perform():
        raise exc

    with pytest.raises(trailed) as caught:
        _run(perform)
    assert caught.value is exc and isinstance(exc, HTTPException)
    assert exc.status_code == 503 and exc.detail == {"code": "store_timeout"}
    assert rec.rows[0]["details"] == {**STARTED, "state": "started"}
    assert rec.rows[1]["details"] == {**STARTED, "state": "failed", "failure": failure}
    assert set(rec.rows[1]["details"]) - set(STARTED) == {"state", "failure"}


def test_the_failure_cannot_override_the_state_or_a_started_key(rec: _Recorder) -> None:
    trailed = _trailed()

    async def perform():
        raise trailed(status_code=503, trail_failure={"outcome": "unknown", "error": "TimeoutError"})

    with pytest.raises(trailed):
        _run(perform)
    failed = rec.rows[1]["details"]
    assert failed["state"] == "failed"
    assert {k: failed[k] for k in STARTED} == STARTED


@pytest.mark.parametrize(
    "bad",
    [
        {"outcome": "unknown"},
        {"error": "TimeoutError"},
        {"outcome": "unknown", "error": "TimeoutError", "state": "completed"},
        {"outcome": "unknown", "error": "TimeoutError", "detail": "x"},
        {"outcome": 1, "error": "TimeoutError"},
        {"outcome": "unknown", "error": ["TimeoutError"]},
        {},
    ],
)
def test_a_trail_failure_with_any_other_shape_is_refused(bad: dict) -> None:
    with pytest.raises(ValueError):
        _trailed()(status_code=503, trail_failure=bad)


def test_trail_failure_is_keyword_only_and_required() -> None:
    trailed = _trailed()
    with pytest.raises(TypeError):
        trailed(503)  # no trail_failure
    with pytest.raises(TypeError):
        trailed(503, "detail", None, {"outcome": "unknown", "error": None})


def test_the_failure_reaches_the_real_chain(monkeypatch: pytest.MonkeyPatch) -> None:
    """Through the real ``record_admin_change`` on the in-memory audit collection."""
    audit = _FakeAuditColl()
    monkeypatch.setattr(database_mod, "admin_audit_collection", audit)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", _FakeMetaColl())
    trailed = _trailed()

    async def perform():
        raise trailed(status_code=503, trail_failure={"outcome": "not_found_at_check", "error": "TimeoutError"})

    with pytest.raises(trailed):
        _run(perform)
    states = [(r["action"], r["details"]["state"]) for r in audit.rows]
    assert states == [("golden.action", "started"), ("golden.action", "failed")]
    assert audit.rows[1]["details"]["failure"] == {"outcome": "not_found_at_check", "error": "TimeoutError"}
    assert "failure" not in audit.rows[0]["details"]


# --- no existing caller changed ---------------------------------------------------------------------------------


def test_only_identity_rules_raises_the_subclass() -> None:
    users = sorted(
        str(p.relative_to(APP))
        for p in APP.rglob("*.py")
        if re.search(r"\bTrailedHTTPException\b", p.read_text(encoding="utf-8", errors="replace"))
    )
    assert users == ["admin_audit_chain.py", "identity/rules.py"], users
    chain = (APP / "admin_audit_chain.py").read_text(encoding="utf-8")
    assert not re.search(r"raise\s+TrailedHTTPException", chain)
