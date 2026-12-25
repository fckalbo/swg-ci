"""W11 s4 round 2b (grok P3 on round 2a): the fence against a transaction still in flight on the server.

The client gave up on a write during its commit (``WRITE_TIMEOUT_SECONDS``), but the server still holds the
transaction. As in Mongo, the fence's marker insert on the write id then waits for that transaction to end,
bounded by the fence's own timeout:

- (a) the server commits while the fence waits: duplicate key, "landed", the normal answer;
- (b) the server aborts while the fence waits: the marker goes in, "not landed", 503 ``store_unavailable``;
- (c) the transaction is still open at the fence's bound: "unknown", 503 ``store_timeout``.

Each case drives a real concurrent write and fence on one event loop (``FakeMongo.server_holds``). The real
in-flight stall on a replica set is lab L8.
"""

from __future__ import annotations

import asyncio
import importlib

import pytest
from fastapi import HTTPException

from sidecar.tests.identity_rules_env import GROUP, body, host
from sidecar.tests.test_w11_s04_store_timeout_fence import STORE_TIMEOUT, direct  # noqa: F401 - fixture

ACTION = "identity_rule.create"


def _rules():
    return importlib.import_module("sidecar.app.identity.rules")


def _create_while_the_server_holds(env, monkeypatch: pytest.MonkeyPatch, *, verdict: str, after: float,
                                   fence_bound: float | None = None):
    """Create a rule whose commit outlasts the write bound; the server ends it ``after`` s later with ``verdict``."""
    rules = _rules()
    monkeypatch.setattr(rules, "WRITE_TIMEOUT_SECONDS", 0.2)
    if fence_bound is not None:
        monkeypatch.setattr(rules, "FENCE_TIMEOUT_SECONDS", fence_bound)
    env.mongo.delays["commit"] = 5.0  # the client's commit never returns in time
    decided: list[str] = []

    async def decide() -> str:
        await asyncio.sleep(after)
        env.mongo.events.append(("server", "decided", verdict))
        decided.append(verdict)
        return verdict

    env.mongo.server_holds = decide

    async def run():
        try:
            out = await rules.create_identity_rule(
                rules.RuleCreateBody(**body(scope="group", subject=GROUP, target=host("late.example"))),
                None,
                env.principal,
            )
        except HTTPException as exc:
            out = exc
        tasks = getattr(env.mongo, "server_tasks", [])  # the fakes before round 2b have no server
        open_at_answer = [t for t in tasks if not t.done()]
        await asyncio.gather(*tasks)  # let the server end it before the loop closes
        return out, len(open_at_answer)

    out, open_at_answer = asyncio.run(run())
    return out, decided, open_at_answer


def _last(events: list, event: tuple) -> int:
    return len(events) - 1 - events[::-1].index(event)


def _failure(env) -> dict:
    rows = [r["details"] for r in env.trail.rows if r["action"] == ACTION and r["details"]["state"] == "failed"]
    assert len(rows) == 1, env.trail.rows
    return rows[0]["failure"]


def test_a_the_server_commits_while_the_fence_waits_and_the_write_landed(direct, monkeypatch) -> None:
    out, decided, open_at_answer = _create_while_the_server_holds(direct, monkeypatch, verdict="commit", after=0.1)
    assert decided == ["commit"] and open_at_answer == 0
    assert isinstance(out, dict), out
    rule = out["rule"]
    assert rule["id"] in direct.mongo.rules.docs and direct.mongo.rev() == 1
    assert direct.trail.states(ACTION) == ["started", "completed"]
    assert len(direct.mongo.fence_writes) == 1 and len(direct.mongo.receipts()) == 1
    assert not [d for d in direct.mongo.writes.docs.values() if d.get("abandoned")]
    ev = direct.mongo.events
    assert ev.index(("server", "decided", "commit")) < ev.index(("mongo", "txn", "commit"))


def test_b_the_server_aborts_while_the_fence_waits_and_the_write_did_not_land(direct, monkeypatch) -> None:
    out, decided, open_at_answer = _create_while_the_server_holds(direct, monkeypatch, verdict="abort", after=0.1)
    assert decided == ["abort"] and open_at_answer == 0
    assert isinstance(out, HTTPException) and out.status_code == 503
    assert out.detail["code"] == "store_unavailable" and "not made" in out.detail["message"]
    assert _failure(direct) == {"outcome": "not_found_at_check", "error": "TimeoutError"}
    assert direct.mongo.rules.docs == {} and direct.mongo.rev() == 0 and direct.mongo.receipts() == []
    markers = [d for d in direct.mongo.writes.docs.values() if d.get("abandoned")]
    assert len(markers) == 1
    ev = direct.mongo.events
    # The marker went in only after the server's abort: the fence waited for it.
    assert ev.index(("server", "decided", "abort")) < ev.index(("mongo", "txn", "abort"))
    assert ev.index(("mongo", "txn", "abort")) < _last(ev, ("mongo", "identity_rule_writes", "insert_one"))


def test_c_a_transaction_still_open_at_the_fences_bound_is_unknown(direct, monkeypatch) -> None:
    out, decided, open_at_answer = _create_while_the_server_holds(
        direct, monkeypatch, verdict="abort", after=0.6, fence_bound=0.1
    )
    assert open_at_answer == 1  # answered while the server still held the transaction
    assert isinstance(out, HTTPException) and out.status_code == 503 and out.detail == STORE_TIMEOUT
    assert _failure(direct) == {"outcome": "unknown", "error": "TimeoutError"}
    assert decided == ["abort"]  # the server ended it afterwards; the marker never went in
    assert not [d for d in direct.mongo.writes.docs.values() if d.get("abandoned")]
    assert direct.mongo.rules.docs == {} and direct.mongo.rev() == 0
