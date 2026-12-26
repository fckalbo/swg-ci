"""W11 A35 (T-R-01 base): the one role table, its pinned snapshot, and a walk of every console route.

* Every route of the live app is classified; one the table cannot classify fails (never public).
* The table equals ``fixtures/role_table_snapshot.json``: adding, removing or regating a route
  without updating the snapshot in the same change fails here, naming the route and the diff.
  Print the new snapshot with ``python -m sidecar.app.role_table`` and review the diff.
* The gate-to-role map comes from ``rbac.principal_has_required_role`` (no second copy).
* The reviewed handler-check list matches the handlers' source.
* Behavioural walk: each console role (Bearer console JWT), each API-token role (``_ROLE_RANK``) and
  no credential x every console route. The server answers 401/403 exactly where the table says the
  caller fails, and something else where it passes. Two handler-gated sign-in routes are left out,
  each with its reason in ``role_table.HANDLER_CHECKS``; the test pins that list.
* For the walk the module gates, the AI guard gate, the W8 switch and the licence are open and the write
  limit is raised: each answers before or after the role check, never instead of it.
* No side effects: every handler is replaced by a stub for the walk (it answers 200 with a header
  naming the route), so no handler body runs. The only exception is a token on a route whose handler
  refuses tokens itself: the real handler runs, and only after an AST check showed that the refusal is
  its first statement. Stores are in-memory fakes; no Mongo, Redis or network.
* ``GET /api/user/permissions`` returns the caller's own gates, the token flag and the table version only.
"""

from __future__ import annotations

import ast
import hashlib
import inspect
import json
import re
import secrets
import textwrap
import time
import typing
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

import pytest
from fastapi import Depends, FastAPI
from fastapi.responses import Response
from fastapi.testclient import TestClient
from pydantic import BaseModel

from sidecar.app import admin_rate_limit
from sidecar.app import api_tokens
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import rbac
from sidecar.app import role_table
from sidecar.app.admin_identity import get_admin_identity
from sidecar.app.ai_pack import gate as ai_gate_mod
from sidecar.app.auth import CONSOLE_ROLES, Identity
from sidecar.app.jwt_tokens import issue_access_token
from sidecar.app.licensing import guard as licence_guard
from sidecar.app.licensing.schema import LicenseContext, LicenseStatus
from sidecar.app.modules import effective as modules_effective
from sidecar.tests.fake_admin_users import account, session_env
from sidecar.tests.test_api_tokens import FakeApiTokens

SNAPSHOT = Path(__file__).resolve().parent / "fixtures" / "role_table_snapshot.json"
STUB_HEADER = "x-role-table-walk"
REFUSED = (401, 403)
TOKEN_ROLES = tuple(sorted(api_tokens._ROLE_RANK))

# Every dependency a console route's tree may hold, reviewed for the walk: what it does with the
# stubbed handler, and why that has no effect outside the in-memory fakes. A new dependency fails the
# walk until it is reviewed here.
REVIEWED_DEPENDENCIES: dict[str, str] = {
    "sidecar.app.admin_identity.get_admin_identity": "resolves the caller: in-memory accounts, token store and JWT check",
    "sidecar.app.rbac.require_role.<locals>._checker": "role check only",
    "sidecar.app.admin_rate_limit.with_write_limit.<locals>._dep": "role check, then a counter in the fake Redis",
    "sidecar.app.modules.effective.require_module.<locals>._dep": "module gate (409): open for the walk",
    "sidecar.app.ai_pack.gate.require_ai_guard.<locals>._dep": "module gate (409): open for the walk",
    "sidecar.app.console_switch.require_console_w8": "W8 switch (404): on for the walk",
    "sidecar.app.licensing.guard.get_license_context": "overridden: an active licence, no store read",
    "sidecar.app.licensing.guard.require_feature.<locals>._checker": "entitlement on that licence (enforcement off)",
    "sidecar.app.integrations.email_ingest_routes._authorize_ingest": (
        "no emitter token sent (returns False before any read), then get_admin_identity and an admin check"
    ),
}


# --- the table --------------------------------------------------------------------------------------


def _table() -> dict[str, Any]:
    return role_table.build_table(app_main.app)


def test_every_route_is_classified() -> None:
    rows = role_table.build_rows(app_main.app)  # raises UnclassifiedRoute naming every unknown route
    kinds = {r["kind"] for r in rows}
    assert role_table.KIND_CONSOLE in kinds
    assert all(r["tokens"] in ("refused", "allowed", "n/a") for r in rows)
    console = [r for r in rows if r["kind"] == role_table.KIND_CONSOLE]
    assert all(r["tokens"] != "n/a" for r in console)


def _where(endpoint: Any) -> str:
    fn = inspect.unwrap(endpoint)
    try:
        return f"{Path(inspect.getsourcefile(fn) or '?').name}:{inspect.getsourcelines(fn)[1]}"
    except (OSError, TypeError):
        return role_table._qualname(fn)


def test_every_method_and_path_is_registered_exactly_once() -> None:
    """W11 ruling #7: a second registration never serves (Starlette answers with the first match)."""
    seen: dict[tuple[str, str], list[str]] = {}
    for method, path, _dep, endpoint in role_table.iter_api_routes(app_main.app):
        seen.setdefault((method, path), []).append(_where(endpoint))
    for method, path in role_table.iter_plain_routes(app_main.app):
        seen.setdefault((method, path), []).append("starlette route")
    twice = {f"{m} {p}": where for (m, p), where in sorted(seen.items()) if len(where) > 1}
    assert not twice, f"registered more than once (only the first serves): {twice}"


def test_a_route_nothing_guards_fails_closed() -> None:
    toy = FastAPI()

    @toy.get("/admin/toy-unguarded")
    async def unguarded() -> dict:
        return {}

    @toy.get("/admin/toy-guarded")
    async def guarded(_p: Identity = Depends(rbac.require_role("admin"))) -> dict:
        return {}

    with pytest.raises(role_table.UnclassifiedRoute, match="GET /admin/toy-unguarded"):
        role_table.build_rows(toy)


def _rows_by_key(table: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    return {(r["method"], r["path"]): r for r in table["rows"]}


def _snapshot_diff(pinned: dict[str, Any], live: dict[str, Any]) -> list[str]:
    out: list[str] = []
    old, new = _rows_by_key(pinned), _rows_by_key(live)
    for key in sorted(set(new) - set(old)):
        out.append(f"added   {key[0]} {key[1]}: {new[key]}")
    for key in sorted(set(old) - set(new)):
        out.append(f"removed {key[0]} {key[1]}: {old[key]}")
    for key in sorted(set(old) & set(new)):
        if old[key] != new[key]:
            changed = {f: (old[key].get(f), new[key].get(f)) for f in new[key] if old[key].get(f) != new[key].get(f)}
            out.append(f"changed {key[0]} {key[1]}: {changed}")
    if pinned.get("gate_roles") != live.get("gate_roles"):
        og, ng = pinned.get("gate_roles") or {}, live.get("gate_roles") or {}
        for gate in sorted(set(og) | set(ng)):
            if og.get(gate) != ng.get(gate):
                out.append(f"gate    {gate}: {og.get(gate)} -> {ng.get(gate)}")
    if pinned.get("schema") != live.get("schema"):
        out.append(f"schema  {pinned.get('schema')} -> {live.get('schema')}")
    return out


def test_table_matches_the_pinned_snapshot() -> None:
    live = _table()
    pinned = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    diff = _snapshot_diff(pinned, live)
    assert not diff, (
        "The role table changed. Update sidecar/tests/fixtures/role_table_snapshot.json in the same change "
        "(python -m sidecar.app.role_table > sidecar/tests/fixtures/role_table_snapshot.json) so the gate "
        "change shows in review:\n" + "\n".join(diff)
    )
    # Byte-identical too, so the reviewed file is exactly what the code prints.
    assert SNAPSHOT.read_text(encoding="utf-8") == role_table.canonical_json(live)


def test_gate_roles_are_computed_by_rbac(monkeypatch: pytest.MonkeyPatch) -> None:
    table = _table()
    assert table["gate_roles"]["superadmin"] == ["superadmin"]
    assert table["gate_roles"]["console"] == sorted(CONSOLE_ROLES)
    rbac_gates = [g for g in table["gate_roles"] if role_table.GATE_SESSION not in role_table.gate_atoms(g)]
    assert len(rbac_gates) >= 10
    # No second copy: when rbac refuses everything, every rbac gate passes nobody.
    monkeypatch.setattr(rbac, "principal_has_required_role", lambda _p, _g: False)
    assert role_table.gate_roles(rbac_gates) == {g: [] for g in rbac_gates}


def test_backup_routes_refuse_tokens_in_the_table() -> None:
    rows = _rows_by_key(_table())
    for key in (
        ("POST", "/api/backup/create"),
        ("GET", "/api/backup/download/{filename}"),
        ("POST", "/api/backup/upload"),
        ("POST", "/api/backup/verify"),
        ("POST", "/api/backup/restore"),
    ):
        assert rows[key]["gate"] == "superadmin", key
        assert rows[key]["tokens"] == "refused", key
    assert rows[("GET", "/api/backups")]["tokens"] == "allowed"


def test_permissions_route_is_in_the_table() -> None:
    row = _rows_by_key(_table())[("GET", "/api/user/permissions")]
    assert row["kind"] == role_table.KIND_CONSOLE
    assert row["gate"] == "console"
    assert row["tokens"] == "allowed"


# --- W11 rulings #6, #8, #14 -------------------------------------------------------------------------

_FILE_LINE = re.compile(r"\b[\w/]+\.py:\d+")


def _console_rows() -> list[dict[str, Any]]:
    return [r for r in _table()["rows"] if r["kind"] == role_table.KIND_CONSOLE]


def test_session_gate_routes_are_the_reviewed_header_reads() -> None:
    """#6: a console route with no role check is in the reviewed list (with its file:line), and only those."""
    handler_session = {k for k, c in role_table.HANDLER_CHECKS.items() if c.gate == role_table.GATE_SESSION}
    session_rows = {(r["method"], r["path"]) for r in _console_rows() if r["gate"] == role_table.GATE_SESSION}
    assert set(role_table.SESSION_GATE_ROUTES) == {
        ("GET", "/api/dashboard/system-health"),
        ("GET", "/api/dashboard/policy-applied"),
    }
    assert session_rows == set(role_table.SESSION_GATE_ROUTES) | handler_session
    for key, reason in role_table.SESSION_GATE_ROUTES.items():
        assert _FILE_LINE.search(reason), (key, reason)


def test_a_console_route_with_no_role_check_that_is_not_reviewed_fails() -> None:
    toy = FastAPI()

    @toy.get("/admin/toy-session-only")
    async def session_only(_p: Identity = Depends(get_admin_identity)) -> dict:
        return {}

    with pytest.raises(role_table.UnclassifiedRoute, match="GET /admin/toy-session-only"):
        role_table.build_rows(toy)


_NOT_SERVED_ROWS = {
    ("GET", "/dns/status"): "auditor",
    ("GET", "/dns/blocks"): "auditor",
    ("POST", "/dns/block"): "admin",
    ("DELETE", "/dns/block"): "admin",
    ("GET", "/intel/status"): "auditor",
    ("POST", "/intel/refresh"): "admin",
}


def test_console_routes_outside_admin_and_api_refuse_tokens() -> None:
    """#14: /dns/* and /intel/* stay refusing API tokens; reviewed entries with file:line, pinned rows."""
    rows = _rows_by_key(_table())
    assert set(role_table.TOKENS_NOT_SERVED) == set(_NOT_SERVED_ROWS)
    outside = {
        (r["method"], r["path"]) for r in _console_rows() if not r["path"].startswith(("/admin/", "/api/"))
    }
    assert outside == set(_NOT_SERVED_ROWS)
    for key, gate in _NOT_SERVED_ROWS.items():
        assert rows[key]["tokens"] == "refused", key
        assert rows[key]["gate"] == gate, key
        assert _FILE_LINE.search(role_table.TOKENS_NOT_SERVED[key]), key


def test_a_console_route_outside_admin_and_api_that_is_not_reviewed_fails() -> None:
    toy = FastAPI()

    @toy.get("/toy/outside")
    async def outside(_p: Identity = Depends(rbac.require_role("auditor"))) -> dict:
        return {}

    with pytest.raises(role_table.UnclassifiedRoute, match="GET /toy/outside"):
        role_table.build_rows(toy)


def test_whitelist_job_status_uses_the_rbac_auditor_gate() -> None:
    """#8: the hand copy of the auditor gate is gone; the route keeps the same callers (the walk proves it)."""
    from sidecar.app import admin_whitelist

    row = _rows_by_key(_table())[("GET", "/admin/whitelist/jobs/{job_id}")]
    assert row == {
        "method": "GET",
        "path": "/admin/whitelist/jobs/{job_id}",
        "kind": "console",
        "gate": "auditor",
        "tokens": "allowed",
        "check": "dependency",
    }
    assert not hasattr(admin_whitelist, "require_auditor_or_policy_editor")
    assert "sidecar.app.admin_whitelist.require_auditor_or_policy_editor" not in role_table.DECLARED_DEPENDENCY_GATES
    # The old helper passed superadmin, admin, auditor and policy_editor (admin_whitelist.py:50 before W11).
    assert _table()["gate_roles"]["auditor"] == sorted({"superadmin", "admin", "auditor", "policy_editor"})


# --- handler checks match the source ------------------------------------------------------------------

# Calls that make a handler decide (part of) who may call it, followed through same-module helpers; and a
# direct read of ``<principal>.roles`` in the handler body. Tenant-scope helpers that read roles in another
# function (e.g. metrics_api._mongo_tenant_filter) are not followed: on the appliance the tenant is "global".
_HANDLER_CHECK_CALLS = frozenset(
    {
        "require_interactive_session",
        "principal_has_required_role",
        "principal_satisfies_admin_required_role",
        "get_admin_identity",
        "resolve_identity_from_session_cookie",
        "_helpdesk_only",
        "_require_helpdesk_activity_scope",
        "_gate_ok",
        "filter_tasks_for_caller",
        "_should_mask_emails",
        "_guard_user_change",
    }
)
_ROLES_READ = "reads .roles"


def _func_node(fn: Any) -> ast.AST:
    src = textwrap.dedent(inspect.getsource(inspect.unwrap(fn)))
    tree = ast.parse(src)
    return next(n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))


def _call_name(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return None


def _called(fn_node: ast.AST) -> set[str]:
    return {name for n in ast.walk(fn_node) if isinstance(n, ast.Call) and (name := _call_name(n))}


def _module_helper(fn: Any, name: str) -> Any | None:
    mod = inspect.getmodule(inspect.unwrap(fn))
    helper = getattr(mod, name, None)
    if inspect.isfunction(helper) and helper.__module__ == mod.__name__:
        return helper
    return None


def _reads_roles(fn_node: ast.AST) -> bool:
    return any(
        isinstance(n, ast.Attribute) and n.attr == "roles" and isinstance(n.value, ast.Name) for n in ast.walk(fn_node)
    )


def _check_calls_from(fn: Any, direct: set[str]) -> set[str]:
    """The access-deciding calls among ``direct`` (calls written in ``fn``) and in the helpers of fn's module they reach."""
    found = direct & _HANDLER_CHECK_CALLS
    seen: set[str] = set()
    todo = [(name, name) for name in direct - _HANDLER_CHECK_CALLS]
    while todo:
        name, chain = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        helper = _module_helper(fn, name)
        if helper is None:
            continue
        try:
            inner = _called(_func_node(helper))
        except (OSError, TypeError):
            continue
        for hit in inner & _HANDLER_CHECK_CALLS:
            found.add(f"{chain}->{hit}")
        todo.extend((n, f"{chain}->{n}") for n in inner - _HANDLER_CHECK_CALLS)
    return found


def _handler_check_calls(fn: Any) -> set[str]:
    """The access-deciding calls a handler makes, itself or through helpers of its own module."""
    node = _func_node(fn)
    found = _check_calls_from(fn, _called(node))
    if _reads_roles(node):
        found.add(_ROLES_READ)
    return found


def _refuses_tokens(calls: set[str]) -> bool:
    return any(c.endswith("require_interactive_session") for c in calls)


def _pos(node: ast.AST) -> tuple[int, int]:
    return (node.lineno, node.col_offset)  # type: ignore[attr-defined]


def _called_outside(fn_node: ast.AST, left_out: tuple[ast.AST, ...]) -> set[str]:
    """The calls written under ``fn_node``, leaving out the subtrees in ``left_out``."""
    out: set[str] = set()
    todo = [fn_node]
    while todo:
        n = todo.pop()
        if any(n is x for x in left_out):
            continue
        if isinstance(n, ast.Call) and (name := _call_name(n)):
            out.add(name)
        todo.extend(ast.iter_child_nodes(n))
    return out


def _body_params(fn: Any) -> dict[str, set[str]]:
    """The handler's request-body parameters (pydantic models): name -> the model's fields."""
    hints = typing.get_type_hints(inspect.unwrap(fn))
    return {
        name: set(t.model_fields)
        for name, t in hints.items()
        if name != "return" and isinstance(t, type) and issubclass(t, BaseModel)
    }


def _field_branch(fn_node: ast.AST, params: set[str], field: str) -> ast.If | None:
    """The ``if`` whose test holds the handler's first read of ``<body>.field``, or None (read first elsewhere)."""
    reads = sorted(
        (
            n
            for n in ast.walk(fn_node)
            if isinstance(n, ast.Attribute) and n.attr == field and isinstance(n.value, ast.Name) and n.value.id in params
        ),
        key=_pos,
    )
    if not reads:
        return None
    return next(
        (n for n in ast.walk(fn_node) if isinstance(n, ast.If) and any(m is reads[0] for m in ast.walk(n.test))),
        None,
    )


def _handler_check_problems(key: tuple[str, str], check: Any, fn: Any) -> list[str]:
    """What is wrong with one HANDLER_CHECKS entry against its handler (empty: it matches).

    ``field_tokens_refused`` (RULING (CTO) W7 RETENTION ROW): each named field is a field of the route's body, the
    handler's first read of it is the test of an ``if`` whose branch calls require_interactive_session (itself or
    through helpers of its module), and the handler reads nothing of the body before the first such ``if``. Those
    branches are then left out when asking whether the whole route refuses tokens; a refusal anywhere else still
    needs ``tokens_refused``."""
    found = _handler_check_calls(fn)
    outside = found
    problems: list[str] = []
    if check.field_tokens_refused:
        node = _func_node(fn)
        params = _body_params(fn)
        branches: list[ast.If] = []
        for field in check.field_tokens_refused:
            names = {p for p, fields in params.items() if field in fields}
            branch = _field_branch(node, names, field) if names else None
            if not names:
                problems.append(f"field {field}: not a field of the route's request body")
            elif branch is None:
                problems.append(f"field {field}: the handler does not read it first in an if")
            elif not _refuses_tokens(_check_calls_from(fn, _called_outside(ast.Module(body=branch.body, type_ignores=[]), ()))):
                problems.append(f"field {field}: the branch that reads it does not call require_interactive_session")
            else:
                branches.append(branch)
        if branches:
            first = min(branches, key=_pos)
            body_names = set(params)
            uses = sorted((n for n in ast.walk(node) if isinstance(n, ast.Name) and n.id in body_names), key=_pos)
            if uses and not any(m is uses[0] for m in ast.walk(first.test)):
                problems.append("the handler reads the body before it refuses tokens for a listed field")
            outside = _check_calls_from(fn, _called_outside(node, tuple(s for b in branches for s in b.body)))
    if check.tokens_refused and not check.gate and not _refuses_tokens(found):
        problems.append("listed as refusing tokens but the handler does not call require_interactive_session")
    if _refuses_tokens(outside) and not (
        check.tokens_refused or api_tokens.path_requires_interactive_session(key[1])
    ):
        problems.append("the handler refuses tokens but the table would say allowed")
    if check.walk_skip and not check.gate:
        problems.append("only a handler-gated route may be left out of the walk")
    return problems


def _console_endpoints() -> dict[tuple[str, str], Any]:
    out: dict[tuple[str, str], Any] = {}
    for method, path, _dep, endpoint in role_table.iter_api_routes(app_main.app):
        out.setdefault((method, path), endpoint)
    return out


def test_handler_check_list_matches_the_handlers() -> None:
    rows = _rows_by_key(_table())
    endpoints = _console_endpoints()
    found = {
        key: calls
        for key, fn in endpoints.items()
        if rows[key]["kind"] == role_table.KIND_CONSOLE and (calls := _handler_check_calls(fn))
    }
    listed = set(role_table.HANDLER_CHECKS)
    unlisted = {k: v for k, v in found.items() if k not in listed}
    stale = sorted(k for k in listed if k not in found)
    assert not unlisted, f"handlers that check access themselves, not in role_table.HANDLER_CHECKS: {unlisted}"
    assert not stale, f"HANDLER_CHECKS entries whose handler no longer checks anything: {stale}"
    for key, check in role_table.HANDLER_CHECKS.items():
        problems = _handler_check_problems(key, check, endpoints[key])
        assert not problems, (key, problems)


# RULING (CTO) W7 RETENTION ROW: one body field of a route refuses API tokens while the route's other fields take
# them (field_tokens_refused). Toy handlers, never served: the checks read their source.


class _ToyFieldBody(BaseModel):
    days: int | None = None
    secret: int | None = None


async def _toy_keep_secret(principal: Identity) -> None:
    api_tokens.require_interactive_session(principal)


async def _toy_note_secret(principal: Identity) -> None:
    rbac.principal_has_required_role(principal, "superadmin")


async def _toy_field_ok(body: _ToyFieldBody, principal: Identity = Depends(rbac.require_role("admin"))) -> dict:
    if body.secret is not None:
        await _toy_keep_secret(principal)
    return {"days": body.days, "secret": body.secret}


async def _toy_field_branch_no_refusal(body: _ToyFieldBody, principal: Identity = Depends(rbac.require_role("admin"))) -> dict:
    if body.secret is not None:
        await _toy_note_secret(principal)
    return {"days": body.days, "secret": body.secret}


async def _toy_field_and_whole_route(body: _ToyFieldBody, principal: Identity = Depends(rbac.require_role("admin"))) -> dict:
    api_tokens.require_interactive_session(principal)
    if body.secret is not None:
        await _toy_keep_secret(principal)
    return {"days": body.days}


async def _toy_field_read_first_elsewhere(body: _ToyFieldBody, principal: Identity = Depends(rbac.require_role("admin"))) -> dict:
    saved = {"secret": body.secret}
    if body.secret is not None:
        await _toy_keep_secret(principal)
    return saved


async def _toy_body_read_before_refusal(body: _ToyFieldBody, principal: Identity = Depends(rbac.require_role("admin"))) -> dict:
    data = body.model_dump()
    if body.secret is not None:
        await _toy_keep_secret(principal)
    return data


_TOY_FIELD_KEY = ("PUT", "/admin/toy-field")


def _toy_field_check(**kw: Any) -> Any:
    return role_table.HandlerCheck("toy.py:1 a toy field rule", **{"field_tokens_refused": ("secret",), **kw})


def test_a_field_whose_branch_refuses_tokens_matches_and_the_route_still_takes_tokens(monkeypatch) -> None:
    check = _toy_field_check()
    assert _handler_check_problems(_TOY_FIELD_KEY, check, _toy_field_ok) == []
    toy = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    toy.put(_TOY_FIELD_KEY[1])(_toy_field_ok)
    monkeypatch.setitem(role_table.HANDLER_CHECKS, _TOY_FIELD_KEY, check)
    (row,) = role_table.build_rows(toy)
    assert (row["check"], row["tokens"], row["gate"]) == ("dependency+handler", "allowed", "admin")


@pytest.mark.parametrize(
    "handler,problem",
    [
        (_toy_field_branch_no_refusal, "field secret: the branch that reads it does not call require_interactive_session"),
        (_toy_field_read_first_elsewhere, "field secret: the handler does not read it first in an if"),
        (_toy_body_read_before_refusal, "the handler reads the body before it refuses tokens for a listed field"),
        (_toy_field_and_whole_route, "the handler refuses tokens but the table would say allowed"),
    ],
)
def test_a_field_marker_the_handler_does_not_back_fails(handler: Any, problem: str) -> None:
    assert problem in _handler_check_problems(_TOY_FIELD_KEY, _toy_field_check(), handler)


def test_a_whole_route_refusal_still_needs_tokens_refused() -> None:
    """The field marker never stands in for tokens_refused: the unconditional refusal fails without it."""
    problems = _handler_check_problems(_TOY_FIELD_KEY, _toy_field_check(), _toy_field_and_whole_route)
    assert problems == ["the handler refuses tokens but the table would say allowed"]


def test_a_field_marker_naming_no_body_field_fails() -> None:
    problems = _handler_check_problems(_TOY_FIELD_KEY, _toy_field_check(field_tokens_refused=("secrets",)), _toy_field_ok)
    # A marker that backs nothing leaves the branch's refusal counted for the whole route, so that is reported too.
    assert problems == [
        "field secrets: not a field of the route's request body",
        "the handler refuses tokens but the table would say allowed",
    ]


@pytest.mark.parametrize("extra", [{"tokens_refused": True}, {"gate": "admin"}])
def test_a_field_marker_on_a_route_that_refuses_tokens_or_has_a_handler_gate_is_unclassified(monkeypatch, extra) -> None:
    toy = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    toy.put(_TOY_FIELD_KEY[1])(_toy_field_ok)
    monkeypatch.setitem(role_table.HANDLER_CHECKS, _TOY_FIELD_KEY, _toy_field_check(**extra))
    with pytest.raises(role_table.UnclassifiedRoute, match="field_tokens_refused"):
        role_table.build_rows(toy)


def _first_statement_refuses_tokens(fn: Any) -> bool:
    """The handler's first statement (after its docstring and imports) is the token refusal."""

    def first(node: ast.AST) -> ast.stmt | None:
        for stmt in node.body:  # type: ignore[attr-defined]
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                continue
            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                continue
            return stmt
        return None

    stmt = first(_func_node(fn))
    if not (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)):
        return False
    name = _call_name(stmt.value)
    if name == "require_interactive_session":
        return True
    helper = _module_helper(fn, name or "")
    if helper is None:
        return False
    inner = first(_func_node(helper))
    return bool(
        isinstance(inner, ast.Expr)
        and isinstance(inner.value, ast.Call)
        and _call_name(inner.value) == "require_interactive_session"
    )


def _token_refused_in_handler_only() -> set[tuple[str, str]]:
    """Routes where only the handler refuses a token (no prefix match, no exact interactive-only entry): the walk
    runs the real handler. W11 s4 2b: an exact ``TOKEN_INTERACTIVE_ONLY_ROUTES`` entry refuses the token before
    the handler, as a prefix does (the D1 acknowledge has both)."""
    return {
        key
        for key, check in role_table.HANDLER_CHECKS.items()
        if check.tokens_refused and not check.gate and not api_tokens.route_requires_interactive_session(*key)
    }


def test_handler_token_refusal_is_the_first_statement() -> None:
    endpoints = _console_endpoints()
    for key in sorted(_token_refused_in_handler_only()):
        assert _first_statement_refuses_tokens(endpoints[key]), key


# --- the walk ---------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Persona:
    name: str
    role: str | None  # None: no credential
    token: bool = False


PERSONAS: tuple[Persona, ...] = (
    *(Persona(f"console:{r}", r) for r in sorted(CONSOLE_ROLES)),
    *(Persona(f"token:{r}", r, token=True) for r in TOKEN_ROLES),
    Persona("anonymous", None),
)


def _expected_pass(persona: Persona, row: dict[str, Any], gate_roles: dict[str, list[str]]) -> bool:
    if persona.role is None:
        return False
    if persona.token and row["tokens"] != role_table.TOKENS_ALLOWED:
        return False
    return persona.role in gate_roles[row["gate"]]


def _owner(role: str) -> str:
    return f"walk-{role.replace('_', '-')}"


def _mint_api_token(store: FakeApiTokens, role: str) -> str:
    full = "amst_" + secrets.token_urlsafe(32)
    store.docs[f"walk{role}"] = {
        "_id": len(store.docs) + 1,
        "token_id": f"walk{role}",
        "name": f"walk {role}",
        "role": role,
        "scope": api_tokens.SCOPE_CONSOLE,
        "username": _owner(role),
        "prefix": full[5:13],
        "token_hash": hashlib.sha256(full.encode("utf-8")).hexdigest(),
        "created_at": time.time(),
        "expires_at": time.time() + 3600,
        "revoked_at": None,
        "last_used_at": None,
        "last_used_ip": None,
    }
    return full


async def _active_licence() -> LicenseContext:
    return LicenseContext(status=LicenseStatus.ACTIVE, message="role-table walk")


@pytest.fixture
def walk_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[dict[str, dict[str, str]]]:
    roles = sorted(CONSOLE_ROLES | set(TOKEN_ROLES))
    session_env(monkeypatch, tmp_path, [account(_owner(r), [r], auth_changed_at=0, auth_epoch=0) for r in roles])
    store = FakeApiTokens()
    monkeypatch.setattr(
        database_mod, "authenticated_collection", lambda name: store if name == "api_tokens" else None
    )
    # Reach the role gate: modules, AI guard, the W8 console and the licence are open for the walk, and the
    # write limiter does not stop it (each answers before or after the role check, never instead of it).
    monkeypatch.setattr(modules_effective, "registry_available", lambda: False)
    monkeypatch.setattr(ai_gate_mod, "ai_guard_available", lambda: True)
    monkeypatch.setenv(config_mod.CONSOLE_W8_FLAG, "1")
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", False)
    monkeypatch.setattr(admin_rate_limit, "ADMIN_WRITE_LIMIT_PER_MIN", 10**9)
    app_main.app.dependency_overrides[licence_guard.get_license_context] = _active_licence
    creds: dict[str, dict[str, str]] = {"anonymous": {}}
    for role in sorted(CONSOLE_ROLES):
        jwt_ = issue_access_token(sub=_owner(role), tenant_id="global", roles=[role], second_step=True, auth_epoch=0)
        creds[f"console:{role}"] = {"Authorization": f"Bearer {jwt_}"}
    for role in TOKEN_ROLES:
        creds[f"token:{role}"] = {"Authorization": f"Bearer {_mint_api_token(store, role)}"}
    try:
        yield creds
    finally:
        app_main.app.dependency_overrides.pop(licence_guard.get_license_context, None)


def _principal_in(values: dict[str, Any]) -> Identity | None:
    return next((v for v in values.values() if isinstance(v, Identity)), None)


@contextmanager
def _stubbed_handlers(app: FastAPI, real_for_tokens: set[tuple[str, str]]) -> Iterator[list[tuple[str, str]]]:
    """Replace every handler by a stub; record each run. Restored on exit."""
    ran: list[tuple[str, str]] = []
    patched: list[tuple[Any, Any]] = []
    routes: dict[int, tuple[Any, str, set[str]]] = {}
    for method, path, dependant, _endpoint in role_table.iter_api_routes(app):
        routes.setdefault(id(dependant), (dependant, path, set()))[2].add(method)
    for dependant, path, methods in routes.values():
        original = dependant.call
        # The real handler runs for a token only when every method this handler serves is a reviewed
        # in-handler refusal (its first statement refuses the token; checked by the caller).
        real = bool(methods) and all((m, path) in real_for_tokens for m in methods)

        def make(original: Any = original, path: str = path, real: bool = real) -> Any:
            if inspect.iscoroutinefunction(original):

                async def stub(**values: Any) -> Any:
                    principal = _principal_in(values)
                    if real and api_tokens.is_api_token_identity(principal):
                        ran.append(("real", path))
                        return await original(**values)
                    ran.append(("stub", path))
                    return Response(status_code=200, headers={STUB_HEADER: path})

            else:

                def stub(**values: Any) -> Any:  # type: ignore[misc]
                    ran.append(("stub", path))
                    return Response(status_code=200, headers={STUB_HEADER: path})

            return stub

        dependant.call = make()
        patched.append((dependant, original))
    try:
        yield ran
    finally:
        for dependant, original in patched:
            dependant.call = original


def _concrete(path: str) -> str:
    def fill(m: re.Match[str]) -> str:
        conv = m.group(2) or ""
        return "1" if conv in (":int", ":float") else "walkprobe"

    return re.sub(r"\{([^}:]+)(:[^}]+)?\}", fill, path)


# Valid bodies for the writes whose handler refuses a token itself: with ``{}`` the body check (422) would
# answer before the handler, so the walk could not see the refusal. Never sent to a real handler but a token's.
_BODIES: dict[tuple[str, str], dict[str, Any]] = {
    ("PUT", "/admin/metrics-export/push"): {"enabled": False},
    ("POST", "/admin/metrics-export/destinations"): {
        "name": "walk",
        "url": "https://walk.invalid/api/v1/write",
        "ca_pem": "walk",
        "token": "walk",
    },
    ("PUT", "/admin/monitoring/own"): {"on": False},
    ("PUT", "/api/admin/console/switch"): {"on": False},  # ConsoleSwitchBody (W8 #360)
    # W7 endpoint activity (endpoint_activity/routes.py BoxBody, GroupBody, NoticeBody).
    ("PUT", "/admin/endpoint-activity/box"): {"on": False},
    ("PUT", "/admin/endpoint-activity/groups/{group_key}"): {"on": False},
    ("PUT", "/admin/endpoint-activity/notice"): {"contact": "walk", "lang": "en"},
}


def _send(client: TestClient, method: str, path: str, headers: dict[str, str]):
    kwargs: dict[str, Any] = {"headers": dict(headers)}
    if method in ("POST", "PUT", "PATCH"):
        kwargs["json"] = _BODIES.get((method, path), {})
    client.cookies.clear()
    return client.request(method, _concrete(path), **kwargs)


def test_reviewed_dependencies_cover_every_console_route() -> None:
    rows = _rows_by_key(_table())
    unknown: dict[str, list[str]] = {}
    for method, path, dependant, _ep in role_table.iter_api_routes(app_main.app):
        if rows[(method, path)]["kind"] != role_table.KIND_CONSOLE:
            continue
        for call in role_table.dependency_calls(dependant):
            name = role_table._qualname(call)
            if name not in REVIEWED_DEPENDENCIES:
                unknown.setdefault(name, []).append(f"{method} {path}")
    assert not unknown, f"dependencies the walk has not reviewed: { {k: v[:3] for k, v in unknown.items()} }"


def test_walk_every_console_route_per_role_and_token(walk_env) -> None:
    table = _table()
    gate_roles = table["gate_roles"]
    skipped = {k for k, c in role_table.HANDLER_CHECKS.items() if c.walk_skip}
    # Only these two handler-gated routes are left out (reasons in HANDLER_CHECKS); nothing else may be.
    assert skipped == {("GET", "/api/auth/session-check"), ("POST", "/api/auth/totp/regenerate-recovery-codes")}
    rows = [
        r
        for r in table["rows"]
        if r["kind"] == role_table.KIND_CONSOLE and (r["method"], r["path"]) not in skipped
    ]
    real_for_tokens = _token_refused_in_handler_only()
    endpoints = _console_endpoints()
    for key in real_for_tokens:  # never run a real handler unless its first statement refuses the token
        assert _first_statement_refuses_tokens(endpoints[key]), key
    wrong: list[str] = []
    calls = 0
    outcome: dict[str, int] = {}
    with _stubbed_handlers(app_main.app, real_for_tokens) as ran:
        client = TestClient(app_main.app, raise_server_exceptions=False)
        for row in rows:
            for persona in PERSONAS:
                before = len(ran)
                r = _send(client, row["method"], row["path"], walk_env[persona.name])
                calls += 1
                outcome[str(r.status_code)] = outcome.get(str(r.status_code), 0) + 1
                should = _expected_pass(persona, row, gate_roles)
                where = f"{persona.name} {row['method']} {row['path']} (gate {row['gate']}, tokens {row['tokens']})"
                if should:
                    if r.status_code in REFUSED:
                        wrong.append(f"{where}: refused {r.status_code} {r.text[:120]}")
                    elif r.status_code == 200 and r.headers.get(STUB_HEADER) != row["path"]:
                        wrong.append(f"{where}: 200 not from the stub of this route ({r.headers.get(STUB_HEADER)})")
                    elif r.status_code not in (200, 422):
                        wrong.append(f"{where}: unexpected {r.status_code} {r.text[:120]}")
                else:
                    if r.status_code not in REFUSED:
                        wrong.append(f"{where}: not refused, {r.status_code}")
                    if any(kind == "stub" for kind, _p in ran[before:]):
                        wrong.append(f"{where}: refused caller reached the handler")
    assert calls == len(rows) * len(PERSONAS)
    assert not wrong, f"{len(wrong)} of {calls} calls disagree with the role table:\n" + "\n".join(wrong[:80])
    stubbed = sum(1 for kind, _p in ran if kind == "stub")
    real = [p for kind, p in ran if kind == "real"]
    print(
        f"role-table walk: {len(rows)} console routes x {len(PERSONAS)} callers = {calls} calls; "
        f"status {dict(sorted(outcome.items()))}; stub ran {stubbed}; real token refusals {len(real)}"
    )
    assert stubbed == outcome.get("200", 0)  # every 200 came from a stub: no real handler answered
    # The real handler ran only for the reviewed in-handler token refusals, and each of them was exercised.
    assert set(real) == {p for _m, p in real_for_tokens}


# --- GET /api/user/permissions ------------------------------------------------------------------------


def test_permissions_returns_only_the_callers_own_view(walk_env) -> None:
    table = _table()
    version = role_table.table_version(table)
    single = {a for g in table["gate_roles"] for a in role_table.gate_atoms(g)} - {role_table.GATE_SESSION}
    client = TestClient(app_main.app, raise_server_exceptions=False)
    for persona in PERSONAS:
        r = client.get("/api/user/permissions", headers=walk_env[persona.name])
        if persona.role is None:
            assert r.status_code == 401, r.text
            continue
        assert r.status_code == 200, (persona, r.text)
        body = r.json()
        assert set(body) == {"table_version", "api_token", "gates"}, body
        assert body["table_version"] == version
        assert body["api_token"] is persona.token
        expected = sorted(
            g for g in single if role_table.principal_passes(Identity("global", "x", {}, [persona.role]), g)
        )
        assert body["gates"] == expected, persona
        assert set(body["gates"]) <= single
        assert "rows" not in r.text and "/admin/" not in r.text


def test_permissions_refuses_a_principal_with_no_console_role(walk_env, monkeypatch: pytest.MonkeyPatch) -> None:
    _ = walk_env

    async def outsider() -> Identity:
        return Identity(tenant_id="global", user_id="svc", claims={}, roles=["some_service"])

    app_main.app.dependency_overrides[get_admin_identity] = outsider
    try:
        r = TestClient(app_main.app, raise_server_exceptions=False).get("/api/user/permissions")
    finally:
        app_main.app.dependency_overrides.pop(get_admin_identity, None)
    assert r.status_code == 403, r.text


def test_a_field_marker_on_a_route_api_tokens_already_refuses_is_unclassified(monkeypatch) -> None:
    toy = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    toy.put(_TOY_FIELD_KEY[1])(_toy_field_ok)
    monkeypatch.setitem(role_table.HANDLER_CHECKS, _TOY_FIELD_KEY, _toy_field_check())
    monkeypatch.setattr(api_tokens, "route_requires_interactive_session", lambda m, p: (m, p) == _TOY_FIELD_KEY)
    with pytest.raises(role_table.UnclassifiedRoute, match="refuses API tokens already"):
        role_table.build_rows(toy)
