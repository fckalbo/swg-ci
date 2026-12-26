"""W11 A35: one role table for the Admin API, derived from the live FastAPI app (server half).

Who may call a route is decided once, on the server, by the route's dependency tree: the
``required_role`` that ``rbac.require_role`` captured (also through ``auth.require_role`` and
``with_write_limit``), and, for console API tokens, ``api_tokens.route_requires_interactive_session``
plus the handlers that call ``require_interactive_session``. This module only reads that tree; it holds
no second copy of the role rules.

* ``build_table(app)``: one row per (method, path): ``kind``, ``gate``, ``tokens``, ``check``.
* ``gate_roles(gates)``: each gate and the console roles that pass it, from
  ``rbac.principal_has_required_role``.
* ``GET /api/user/permissions``: the caller's own gates, whether it is an API token, the table version.

A route with no recognised check that is not in the reviewed lists below raises ``UnclassifiedRoute``:
it is never treated as public. The pinned copy is ``sidecar/tests/fixtures/role_table_snapshot.json``;
``python -m sidecar.app.role_table`` prints it. The walk is ``sidecar/tests/test_w11_a35_role_table.py``.
Later routes (W11 person report, group rules) need no entry here when they gate with
``require_role``; a new virtual gate in ``rbac.py`` shows up in ``gate_roles`` by itself.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import logging
import re
from dataclasses import dataclass
from typing import Any, Iterable, Iterator

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.routing import APIRoute
from starlette.routing import Route

from . import api_tokens, rbac
from .admin_identity import get_admin_identity
from .auth import CONSOLE_ROLES, Identity
from .rbac import require_role

logger = logging.getLogger(__name__)
router = APIRouter(tags=["user"])

SCHEMA = 1
KIND_CONSOLE = "console"  # a console principal: session cookie, console JWT or API token
KIND_PILOT = "pilot"  # a Windows agent device token (/pilot, data plane)
KIND_CLASSIFY = "classify"  # the gateway (Wasm / Lua) with a classify-audience JWT (data plane)
KIND_SERVICE = "service"  # an internal service or integration credential
KIND_PUBLIC = "public"  # no credential, or one the handler checks (sign-in, block page)
GATE_SESSION = "session"  # any principal get_admin_identity accepts; no role check
TOKENS_REFUSED = "refused"
TOKENS_ALLOWED = "allowed"
TOKENS_NA = "n/a"  # not a console route: a console API token is not a credential there

# The code object every ``rbac.require_role(...)`` checker shares: how a gate is found in a tree.
_RBAC_CHECKER_CODE = require_role("console").__code__


class UnclassifiedRoute(RuntimeError):
    """A route the table cannot classify. Never treated as public."""


@dataclass(frozen=True)
class HandlerCheck:
    """A console route whose handler decides part of who may call it. Reviewed by hand."""

    reason: str
    gate: str | None = None  # set when the handler is the gate (the dependency tree has none)
    tokens_refused: bool = False
    walk_skip: str | None = None  # why the behavioural walk cannot cover it (handler-gated routes)
    # Body fields that refuse API tokens on their own while the route's other fields take them (RULING (CTO) W7
    # RETENTION ROW). The handler reads each one first in an ``if`` whose branch calls require_interactive_session,
    # before it reads anything else of the body (pinned by test_w11_a35_role_table). The row stays tokens "allowed"
    # with check "...+handler": a token may still change the other fields. Only for a dependency-gated route that
    # takes tokens; a route that refuses them all uses ``tokens_refused``.
    field_tokens_refused: tuple[str, ...] = ()


@dataclass(frozen=True)
class OtherKind:
    """A route that is not a console route: its credential, and why. Reviewed by hand."""

    kind: str
    credential: str
    reason: str
    # The dependencies are chosen at import from config (they differ between boxes): this entry is the
    # row whatever the tree holds.
    config_dependent: bool = False


# Dependencies (module.qualname) that mark a route as not a console route: (kind, credential).
CREDENTIAL_DEPENDENCIES: dict[str, tuple[str, str]] = {
    "sidecar.app.pilot.routes.get_pilot_device": (KIND_PILOT, "pilot device JWT (aud swg-pilot-device)"),
    "sidecar.app.auth.get_current_identity": (KIND_CLASSIFY, "classify-audience JWT"),
    "sidecar.app.auth.require_envoy_wasm_identity": (KIND_CLASSIFY, "gateway Wasm service JWT (sub envoy-wasm)"),
    "sidecar.app.scan.auth.require_scan_bearer_identity": (KIND_CLASSIFY, "classify-audience JWT (download scan)"),
    "sidecar.app.ai_pack.internal_routes.require_ai_guard_token": (KIND_SERVICE, "X-SWG-Internal-Token (AI guard)"),
}

# Dependencies that check the console role themselves instead of through rbac.require_role. Each is
# given the rbac gate with the same pass set (the walk proves the server agrees): (gate, reason).
DECLARED_DEPENDENCY_GATES: dict[str, tuple[str, str]] = {
    "sidecar.app.integrations.email_ingest_routes._authorize_ingest": (
        "admin",
        "email_ingest_routes.py:45-79: the mail emitter's X-SWG-Email-Emitter-Token, or a console principal "
        "passing rbac 'admin'",
    ),
}

# Console routes with no role check at all (gate "session": any principal get_admin_identity accepts,
# API tokens of every role included). Reviewed one by one: a console route whose gate comes out as
# "session" and is not here (or a handler-gated HANDLER_CHECKS entry) is unclassified.
SESSION_GATE_ROUTES: dict[tuple[str, str], str] = {
    ("GET", "/api/dashboard/system-health"): "metrics_api.py:2346: header read every role sees (W11 ruling #6)",
    ("GET", "/api/dashboard/policy-applied"): "metrics_api.py:2741: header read every role sees (W11 ruling #6)",
}

# Console routes outside /admin/ and /api/: api_tokens.resolve_api_token never serves them
# (api_tokens.py:143, 303), so a console API token is refused. Reviewed: a new console route outside
# those prefixes is unclassified until it is listed here (W11 ruling #14: these stay refusing tokens).
_NOT_SERVED = "a console route outside /admin and /api, so resolve_api_token never serves it"
TOKENS_NOT_SERVED: dict[tuple[str, str], str] = {
    ("GET", "/dns/status"): f"dns/routes.py:118: {_NOT_SERVED}",
    ("GET", "/dns/blocks"): f"dns/routes.py:27: {_NOT_SERVED}",
    ("POST", "/dns/block"): f"dns/routes.py:35: {_NOT_SERVED}",
    ("DELETE", "/dns/block"): f"dns/routes.py:81: {_NOT_SERVED}",
    ("GET", "/intel/status"): f"intel/routes.py:34: {_NOT_SERVED}",
    ("POST", "/intel/refresh"): f"intel/routes.py:15: {_NOT_SERVED}",
}

# W11 A38b (CTO ruling W11 role table #10): a superadmin write (every gate atom superadmin, any method but GET)
# refuses console API tokens (api_tokens.TOKEN_INTERACTIVE_ONLY_ROUTES), unless it is listed here:
# (method, path) -> the reason, with the file:line of the real token caller that needs it. A token-allowed
# superadmin write in neither list is unclassified, so a new one nobody classed fails the table. Empty: no
# real caller sends a console API token to any of them (W11 A38b report §2).
SUPERADMIN_WRITE_TOKEN_ALLOWED: dict[tuple[str, str], str] = {}
_CALLER_FILE_LINE = re.compile(r"[\w./-]+\.[A-Za-z]+:\d+")

_INTERACTIVE = "require_interactive_session first: a console API token is refused"
_PREFIX = "; the path is also in api_tokens.TOKEN_INTERACTIVE_ONLY_PREFIXES"

HANDLER_CHECKS: dict[tuple[str, str], HandlerCheck] = {
    # --- token refused in the handler -----------------------------------------------------------
    ("GET", "/admin/api-tokens"): HandlerCheck(f"api_tokens.py:501 {_INTERACTIVE}{_PREFIX}", tokens_refused=True),
    ("POST", "/admin/api-tokens"): HandlerCheck(f"api_tokens.py:535 {_INTERACTIVE}{_PREFIX}", tokens_refused=True),
    ("POST", "/admin/api-tokens/revoke"): HandlerCheck(
        f"api_tokens.py:619 {_INTERACTIVE}{_PREFIX}", tokens_refused=True
    ),
    ("POST", "/admin/audit/incomplete/acknowledge"): HandlerCheck(
        f"admin.py:1421 {_INTERACTIVE}{_PREFIX}", tokens_refused=True
    ),
    ("POST", "/admin/console-security/begin-enrolment"): HandlerCheck(
        f"admin.py:1799 {_INTERACTIVE}{_PREFIX}", tokens_refused=True
    ),
    ("GET", "/admin/console-security/pending-recovery"): HandlerCheck(
        f"admin.py:1827 {_INTERACTIVE}{_PREFIX}", tokens_refused=True
    ),
    ("POST", "/admin/console-security/reissue-recovery"): HandlerCheck(
        f"admin.py:1894 {_INTERACTIVE}{_PREFIX}", tokens_refused=True
    ),
    ("POST", "/admin/console-security/acknowledge-recovery"): HandlerCheck(
        f"admin.py:1981 {_INTERACTIVE}{_PREFIX}", tokens_refused=True
    ),
    ("PUT", "/admin/console-security"): HandlerCheck(f"admin.py:2026 {_INTERACTIVE}{_PREFIX}", tokens_refused=True),
    ("GET", "/admin/metrics-export/destinations"): HandlerCheck(f"metrics_export.py:127 {_INTERACTIVE}", tokens_refused=True),
    ("GET", "/admin/metrics-export/push"): HandlerCheck(f"metrics_push.py:259 _gate: {_INTERACTIVE}", tokens_refused=True),
    ("PUT", "/admin/metrics-export/push"): HandlerCheck(f"metrics_push.py:269 _gate: {_INTERACTIVE}", tokens_refused=True),
    ("POST", "/admin/metrics-export/destinations"): HandlerCheck(
        f"metrics_push.py:300 _gate: {_INTERACTIVE}", tokens_refused=True
    ),
    ("DELETE", "/admin/metrics-export/destinations/{name}"): HandlerCheck(
        f"metrics_push.py:345 _gate: {_INTERACTIVE}", tokens_refused=True
    ),
    ("GET", "/admin/monitoring/own"): HandlerCheck(f"own_monitoring.py:215 _gate: {_INTERACTIVE}", tokens_refused=True),
    ("PUT", "/admin/monitoring/own"): HandlerCheck(f"own_monitoring.py:227 _gate: {_INTERACTIVE}", tokens_refused=True),
    ("POST", "/api/v1/identity/rules/{rule_id}/acknowledge"): HandlerCheck(
        f"identity/rules.py:1262 {_INTERACTIVE}; also an exact api_tokens.TOKEN_INTERACTIVE_ONLY_ROUTES entry",
        tokens_refused=True,
    ),
    ("GET", "/api/admin/console/switch"): HandlerCheck(f"console_switch.py:161 {_INTERACTIVE}", tokens_refused=True),
    ("PUT", "/api/admin/console/switch"): HandlerCheck(f"console_switch.py:172 {_INTERACTIVE}", tokens_refused=True),
    # W7 endpoint activity (build plan §19; ruling #10): superadmin only, never through a console API token.
    ("GET", "/admin/endpoint-activity"): HandlerCheck(
        f"endpoint_activity/routes.py:196 {_INTERACTIVE}", tokens_refused=True
    ),
    ("PUT", "/admin/endpoint-activity/box"): HandlerCheck(
        f"endpoint_activity/routes.py:204 {_INTERACTIVE}", tokens_refused=True
    ),
    ("PUT", "/admin/endpoint-activity/groups/{group_key}"): HandlerCheck(
        f"endpoint_activity/routes.py:232 {_INTERACTIVE}", tokens_refused=True
    ),
    ("PUT", "/admin/endpoint-activity/notice"): HandlerCheck(
        f"endpoint_activity/routes.py:274 {_INTERACTIVE}", tokens_refused=True
    ),
    # W7 AS-2: only the endpoint_activity field (superadmin, interactive session); the other retention fields
    # keep the route's admin gate and still take API tokens (RULING (CTO) W7 RETENTION ROW).
    ("PUT", "/admin/settings/retention"): HandlerCheck(
        "retention_settings.py:321 the endpoint_activity field is superadmin only and refuses a console API token",
        field_tokens_refused=("endpoint_activity",),
    ),
    # --- user accounts: rank checks in the handler (and token refused) ---------------------------
    ("POST", "/admin/users"): HandlerCheck(
        f"admin.py:1482 _guard_user_change: no grant above the caller's own rank{_PREFIX}"
    ),
    ("PUT", "/admin/users/{username}/password"): HandlerCheck(
        f"admin.py:1543 _guard_user_change: an admin cannot change a superadmin account{_PREFIX}"
    ),
    ("PUT", "/admin/users/{username}/roles"): HandlerCheck(
        f"admin.py:1604 _guard_user_change: no change to a higher account, no grant above own rank{_PREFIX}"
    ),
    ("PUT", "/admin/users/{username}/disabled"): HandlerCheck(
        f"admin.py:1656 _guard_user_change: an admin cannot lock a superadmin account{_PREFIX}"
    ),
    ("DELETE", "/admin/users/{username}"): HandlerCheck(
        f"admin.py:1705 _guard_user_change: an admin cannot delete a superadmin account{_PREFIX}"
    ),
    ("POST", "/admin/users/{username}/totp-reset"): HandlerCheck(
        f"admin.py:1737 {_INTERACTIVE}; 1743 _guard_user_change on a superadmin account{_PREFIX}",
        tokens_refused=True,
    ),
    # --- the handler is the gate ------------------------------------------------------------------
    ("GET", "/api/auth/session-check"): HandlerCheck(
        "routers/auth.py:719-738: reads only the session cookie (401 without one, 403 below rbac 'admin'); "
        "a Bearer JWT or API token is never read",
        gate="admin",
        tokens_refused=True,
        walk_skip="cookie-only: the walk's callers send Bearer credentials (test_auth_session_check.py covers it)",
    ),
    ("POST", "/api/auth/totp/regenerate-recovery-codes"): HandlerCheck(
        f"routers/auth.py:984-985 get_admin_identity in the handler, then {_INTERACTIVE}{_PREFIX}",
        gate=GATE_SESSION,
        tokens_refused=True,
        walk_skip="the body (a current one-time code) is validated before the handler's own check",
    ),
    # --- role-scoped results in the handler (the dependency gate stays the gate) ------------------
    ("GET", "/api/search"): HandlerCheck(
        "search_api.py:150-245: helpdesk alone needs a 3-character search (400); each result group follows "
        "the gate of its own list (people admin, PCs endpoint_reader, lists auditor, trail audit_reader, "
        "scripts superadmin)"
    ),
    ("GET", "/api/dashboard/traffic-requests"): HandlerCheck(
        "metrics_api.py:737-779: helpdesk alone gets 403 without a search and 400 under 3 characters; "
        "its search covers identity fields only"
    ),
    ("GET", "/api/dashboard/traffic-requests/export"): HandlerCheck(
        "metrics_api.py:669-712 (_traffic_query): helpdesk search is identity fields only"
    ),
    ("GET", "/api/dashboard/trends/meta"): HandlerCheck(
        "dashboard_trends.py:339: lists only the charts whose own gate the caller passes"
    ),
    ("GET", "/api/dashboard/trends/{chart}"): HandlerCheck(
        "dashboard_trends.py:537: 403 unless the caller passes the chart's own gate"
    ),
    ("GET", "/api/user/dashboard"): HandlerCheck(
        "dashboard/routes.py:105-118, 208-211: widgets and health strip follow each widget's own gate"
    ),
    ("PUT", "/api/user/dashboard"): HandlerCheck(
        "dashboard/routes.py:105-118, 278-305: a widget the caller's gates do not open is refused"
    ),
    ("DELETE", "/api/user/dashboard"): HandlerCheck(
        "dashboard/routes.py:105-118: the default view returned follows each widget's own gate"
    ),
    ("GET", "/api/user/dashboard/catalog"): HandlerCheck(
        "dashboard/routes.py:105-118: the catalog lists only widgets whose gate the caller passes"
    ),
    ("PUT", "/api/admin/dashboard/defaults/{role}"): HandlerCheck(
        "dashboard/routes.py:411 _refusals (278): a role default may hold only widgets that role's gates open"
    ),
    ("GET", "/api/user/permissions"): HandlerCheck(
        "role_table.py my_permissions: returns the caller's own gates (no refusal; nothing about other roles)"
    ),
    ("GET", "/api/v1/tasks"): HandlerCheck("tasks/routes.py:66 filter_tasks_for_caller: tasks the caller may see"),
    ("GET", "/api/v1/tasks/{task_id}"): HandlerCheck(
        "tasks/routes.py:112 filter_tasks_for_caller: 404 for a task the caller may not see"
    ),
    ("POST", "/api/v1/tasks/{task_id}/cancel"): HandlerCheck(
        "tasks/routes.py:130 filter_tasks_for_caller: 404 for a task the caller may not see"
    ),
    ("GET", "/admin/directory/users"): HandlerCheck(
        "admin_directory_users.py:123-130, 212: an auditor gets masked e-mail addresses"
    ),
    ("GET", "/admin/appeals"): HandlerCheck(
        "admin_appeals.py:67-75: helpdesk alone sees only appeals assigned to it; tenant scope below admin"
    ),
    ("POST", "/admin/appeals/approve"): HandlerCheck("admin_appeals.py:133-136: tenant scope below admin (403)"),
    ("POST", "/admin/appeals/deny"): HandlerCheck("admin_appeals.py:223-226: tenant scope below admin (403)"),
    ("POST", "/admin/appeals/{appeal_id}/inspect"): HandlerCheck(
        "admin_appeals.py:295-297: tenant scope below admin (403)"
    ),
    ("GET", "/admin/rbi/sessions"): HandlerCheck("admin_rbi.py:208-210: tenant scope below admin"),
    ("GET", "/api/logs/acknowledgments"): HandlerCheck("logs_api.py:487-496: tenant scope below superadmin"),
    ("GET", "/admin/audit"): HandlerCheck("admin.py:1294-1298: tenant filter only for admin and superadmin"),
    ("GET", "/admin/audit/export.csv"): HandlerCheck(
        "admin.py:1326-1330: tenant filter only for admin and superadmin"
    ),
    ("DELETE", "/admin/traffic-logs/{log_id}"): HandlerCheck("admin.py:2189-2192: tenant scope below superadmin (403)"),
    ("GET", "/admin/auth-check"): HandlerCheck("admin.py:1247: returns the caller's own roles (no check)"),
}

_DEV_DOCS = "off on the appliance and in production (main.py _api_docs_kwargs, F-069)"
_LEGACY_DLP = "none: 308 redirect to the gated /api/v1/admin/dlp/... route (routes/dlp_legacy.py, FA-083)"

OTHER_KINDS: dict[tuple[str, str], OtherKind] = {
    ("GET", "/health"): OtherKind(KIND_PUBLIC, "none", "liveness"),
    ("GET", "/ready"): OtherKind(KIND_PUBLIC, "none", "readiness"),
    ("GET", "/api/v1/health"): OtherKind(KIND_PUBLIC, "none", "liveness (v1 namespace)"),
    ("GET", "/hardware-metrics"): OtherKind(
        KIND_SERVICE,
        "METRICS_REQUIRE_AUTH on: get_admin_identity; off: none",
        "main.py _metrics_route_dependencies (chosen at import); outside /admin and /api, so no API token",
        config_dependent=True,
    ),
    ("GET", "/metrics"): OtherKind(
        KIND_SERVICE,
        "METRICS_REQUIRE_AUTH on: scrape JWT or get_admin_identity; off: none",
        "main.py _metrics_route_dependencies(require_metrics_reader) (chosen at import)",
        config_dependent=True,
    ),
    ("GET", "/metrics-export/federate-check"): OtherKind(
        KIND_SERVICE, "metrics_read token", "metrics_export.py:86-92 resolve_metrics_token in the handler (W9-2)"
    ),
    ("POST", "/api/v1/integrations/soar/inbound"): OtherKind(
        KIND_SERVICE, "X-SWG-Soar-Token", "soar_inbound_routes.py:19-30, checked in soar_inbound.handle_inbound_ack"
    ),
    ("GET", "/appeal"): OtherKind(KIND_PUBLIC, "none", "appeals.py:324: static page, rate-limited per address"),
    ("POST", "/appeal"): OtherKind(KIND_PUBLIC, "block-page appeal token", "appeals.py:353: staff browser form"),
    ("POST", "/appeal/rbi/sessions"): OtherKind(
        KIND_PUBLIC, "block-page appeal token", "user_rbi.py:172: safe-browser launch from the block page"
    ),
    ("GET", "/appeal/rbi/launch/{launch_id}"): OtherKind(
        KIND_PUBLIC, "requester-bound launch token", "user_rbi.py:303"
    ),
    ("GET", "/appeal/rbi/launch/{launch_id}/status"): OtherKind(
        KIND_PUBLIC, "requester-bound launch token", "user_rbi.py:333"
    ),
    ("POST", "/lab/benchmark/upload"): OtherKind(KIND_PUBLIC, "none", "lab only: 404 unless LAB_BENCHMARK_UPLOAD"),
    ("GET", "/lab/benchmark/bytes/{size}"): OtherKind(KIND_PUBLIC, "none", "lab only: 404 unless LAB_BENCHMARK_UPLOAD"),
    ("GET", "/lab/benchmark/stream/{size}"): OtherKind(
        KIND_PUBLIC, "none", "lab only: 404 unless LAB_BENCHMARK_UPLOAD"
    ),
    ("POST", "/api/auth/login"): OtherKind(KIND_PUBLIC, "password (+ second step)", "routers/auth.py:375: sign-in"),
    ("GET", "/api/auth/sign-in-options"): OtherKind(KIND_PUBLIC, "none", "routers/auth.py:563: sign-in page options"),
    ("POST", "/api/auth/sso-session"): OtherKind(KIND_PUBLIC, "IdP access token", "routers/auth.py:596: SSO sign-in"),
    ("GET", "/api/auth/broker-sign-in"): OtherKind(
        KIND_PUBLIC,
        "none",
        "routers/auth.py:683 (admin_keycloak_broker.py:284): sign-in page, the company sign-in button state "
        "from MongoDB (W9-4); no issuer, client id or secret",
    ),
    ("POST", "/api/auth/forced-password-change"): OtherKind(
        KIND_PUBLIC, "temporary password (+ second step)", "routers/auth.py:740: after an admin reset; no session"
    ),
    ("POST", "/api/auth/totp/enroll"): OtherKind(KIND_PUBLIC, "enrolment token", "routers/auth.py:830"),
    ("POST", "/api/auth/totp/confirm-enrollment"): OtherKind(KIND_PUBLIC, "enrolment token", "routers/auth.py:867"),
    ("POST", "/api/auth/totp/complete-enrollment"): OtherKind(KIND_PUBLIC, "completion token", "routers/auth.py:951"),
    ("POST", "/api/auth/logout"): OtherKind(KIND_PUBLIC, "none", "routers/auth.py:1056: ends the caller's own cookie"),
    ("POST", "/admin/logout"): OtherKind(KIND_PUBLIC, "none", "admin.py:1267: ends the caller's own cookie"),
    ("POST", "/pilot/enroll"): OtherKind(KIND_PILOT, "one-time enrolment code", "pilot/routes.py:161"),
    **{
        (m, p): OtherKind(KIND_PUBLIC, _LEGACY_DLP, "legacy path")
        for p in ("/admin/dlp/{path:path}", "/api/admin/dlp/{path:path}")
        for m in ("DELETE", "GET", "PATCH", "POST", "PUT")
    },
    **{
        ("GET", p): OtherKind(KIND_PUBLIC, "none", f"API docs, {_DEV_DOCS}", config_dependent=True)
        for p in ("/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc")
    },
}


def _qualname(call: Any) -> str:
    return f"{getattr(call, '__module__', '?')}.{getattr(call, '__qualname__', type(call).__name__)}"


def iter_api_routes(app: Any) -> Iterator[tuple[str, str, Any, Any]]:
    """(method, path, dependant, endpoint) of every API route, through included routers."""
    for route in app.routes:
        if isinstance(route, APIRoute):
            found = [(route.path, route.methods, route.dependant, route.endpoint)]
        elif hasattr(route, "effective_route_contexts"):  # FastAPI keeps included routers lazily
            found = [
                (ctx.path, ctx.methods, ctx.dependant, ctx.original_route.endpoint)
                for ctx in route.effective_route_contexts()
                if isinstance(ctx.original_route, APIRoute)
            ]
        else:
            continue
        for path, methods, dependant, endpoint in found:
            for method in sorted(methods or ()):
                if method not in ("HEAD", "OPTIONS"):
                    yield method, path, dependant, endpoint


def iter_plain_routes(app: Any) -> Iterator[tuple[str, str]]:
    """(method, path) of plain Starlette routes on the app (API docs): no dependency tree."""
    for route in app.routes:
        if isinstance(route, Route) and not isinstance(route, APIRoute):
            for method in sorted(route.methods or {"GET"}):
                if method not in ("HEAD", "OPTIONS"):
                    yield method, route.path


def dependency_calls(dependant: Any) -> list[Any]:
    """Every dependency callable in the tree, depth first, once each."""
    out: list[Any] = []
    seen: set[int] = set()

    def walk(dep: Any) -> None:
        for sub in dep.dependencies:
            if sub.call is not None and id(sub.call) not in seen:
                seen.add(id(sub.call))
                out.append(sub.call)
            walk(sub)

    walk(dependant)
    return out


def required_role_of(call: Any) -> str | None:
    """The gate an ``rbac.require_role`` checker captured, or None for any other callable."""
    if getattr(call, "__code__", None) is not _RBAC_CHECKER_CODE:
        return None
    return str(inspect.getclosurevars(call).nonlocals["required_role"])


def _tokens_reach(path: str) -> bool:
    """Whether resolve_api_token serves this path at all (/admin and /api; never /classify or /pilot)."""
    if path.startswith(api_tokens._FORBIDDEN_PREFIXES):
        return False
    return any(path.startswith(p) for p in api_tokens._ALLOWED_PATH_PREFIXES)


def _row(method: str, path: str, kind: str, gate: str, tokens: str, check: str) -> dict[str, Any]:
    return {"method": method, "path": path, "kind": kind, "gate": gate, "tokens": tokens, "check": check}


def classify_route(method: str, path: str, dependant: Any) -> dict[str, Any]:
    """One table row. Raises UnclassifiedRoute when nothing recognised guards the route."""
    other = OTHER_KINDS.get((method, path))
    if other is not None and other.config_dependent:
        return _row(method, path, other.kind, other.credential, TOKENS_NA, "config")
    calls = dependency_calls(dependant) if dependant is not None else []
    names = [_qualname(c) for c in calls]
    gates = {g for g in (required_role_of(c) for c in calls) if g}
    declared = {DECLARED_DEPENDENCY_GATES[n][0] for n in names if n in DECLARED_DEPENDENCY_GATES}
    console = bool(gates or declared) or get_admin_identity in calls
    credentials = sorted({CREDENTIAL_DEPENDENCIES[n] for n in names if n in CREDENTIAL_DEPENDENCIES})
    handler = HANDLER_CHECKS.get((method, path))
    where = f"{method} {path}"
    if handler is not None and handler.field_tokens_refused and (handler.gate or handler.tokens_refused):
        raise UnclassifiedRoute(
            f"{where}: field_tokens_refused is for a dependency-gated route that takes API tokens "
            "(not with a handler gate or tokens_refused)"
        )
    if console and (credentials or other):
        raise UnclassifiedRoute(f"{where}: a console check and also {credentials or other.credential}")
    if credentials or other:
        if credentials and other:
            raise UnclassifiedRoute(f"{where}: in OTHER_KINDS but it has a credential dependency {credentials}")
        if len(credentials) > 1:
            raise UnclassifiedRoute(f"{where}: more than one credential {credentials}")
        if handler is not None:
            raise UnclassifiedRoute(f"{where}: HANDLER_CHECKS is for console routes only")
        kind, credential = credentials[0] if credentials else (other.kind, other.credential)
        return _row(method, path, kind, credential, TOKENS_NA, "dependency" if credentials else "handler")
    if handler is not None and handler.gate:
        if console:
            raise UnclassifiedRoute(f"{where}: HANDLER_CHECKS gives a gate but the dependency tree has one")
        gates, console = {handler.gate}, True
    if not console:
        raise UnclassifiedRoute(f"{where}: no recognised check (add it to the reviewed lists in role_table.py)")
    gates |= declared
    reached = _tokens_reach(path)
    if reached == ((method, path) in TOKENS_NOT_SERVED):
        raise UnclassifiedRoute(
            f"{where}: a console route outside /admin and /api must be in TOKENS_NOT_SERVED, and only such a route"
        )
    refused = (
        not reached
        or api_tokens.route_requires_interactive_session(method, path)
        or bool(handler and handler.tokens_refused)
    )
    if handler is not None and handler.field_tokens_refused and refused:
        raise UnclassifiedRoute(f"{where}: field_tokens_refused on a route that refuses API tokens already")
    if handler is not None and handler.gate:
        check = "handler"
    elif declared:
        check = "declared"
    else:
        check = "dependency"
    if handler is not None and not handler.gate:
        check += "+handler"
    gate = " & ".join(sorted(gates - {GATE_SESSION})) or GATE_SESSION
    session_reviewed = (method, path) in SESSION_GATE_ROUTES or bool(handler and handler.gate == GATE_SESSION)
    if (gate == GATE_SESSION) != session_reviewed:
        raise UnclassifiedRoute(
            f"{where}: a console route with no role check (gate session) must be in SESSION_GATE_ROUTES, "
            "and only such a route"
        )
    token_superadmin_write = method != "GET" and all(a == "superadmin" for a in gate_atoms(gate)) and not refused
    allowed_reason = SUPERADMIN_WRITE_TOKEN_ALLOWED.get((method, path))
    if allowed_reason is None and token_superadmin_write:
        raise UnclassifiedRoute(
            f"{where}: a superadmin write must refuse API tokens (api_tokens.TOKEN_INTERACTIVE_ONLY_ROUTES), "
            "or be in SUPERADMIN_WRITE_TOKEN_ALLOWED with a reason"
        )
    if allowed_reason is not None and not token_superadmin_write:
        raise UnclassifiedRoute(f"{where}: in SUPERADMIN_WRITE_TOKEN_ALLOWED but not a token-allowed superadmin write")
    if allowed_reason is not None and not _CALLER_FILE_LINE.search(allowed_reason):
        raise UnclassifiedRoute(f"{where}: a SUPERADMIN_WRITE_TOKEN_ALLOWED reason must name the caller's file:line")
    return _row(method, path, KIND_CONSOLE, gate, TOKENS_REFUSED if refused else TOKENS_ALLOWED, check)


def build_rows(app: Any) -> list[dict[str, Any]]:
    """Every route, classified, sorted by path then method. Raises UnclassifiedRoute naming all of them."""
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    errors: list[str] = []
    found = [(m, p, d) for m, p, d, _e in iter_api_routes(app)] + [(m, p, None) for m, p in iter_plain_routes(app)]
    for method, path, dependant in found:
        try:
            row = classify_route(method, path, dependant)
        except UnclassifiedRoute as exc:
            errors.append(str(exc))
            continue
        first = by_key.setdefault((method, path), row)
        if first != row:  # the first registration serves; a shadowed copy must not tell another story
            errors.append(f"{method} {path}: registered twice with different checks {first} / {row}")
    if errors:
        raise UnclassifiedRoute("; ".join(errors))
    return sorted(by_key.values(), key=lambda r: (r["path"], r["method"]))


def gate_atoms(gate: str) -> list[str]:
    return [g.strip() for g in gate.split("&") if g.strip()]


def principal_passes(principal: Identity, gate: str) -> bool:
    """Whether ``principal`` passes a table gate (every atom), by rbac.principal_has_required_role."""
    return all(atom == GATE_SESSION or rbac.principal_has_required_role(principal, atom) for atom in gate_atoms(gate))


def _role_identity(role: str) -> Identity:
    return Identity(tenant_id="global", user_id=f"role:{role}", claims={}, roles=[role])


def gate_roles(gates: Iterable[str]) -> dict[str, list[str]]:
    """Each gate and the console roles that pass it (sorted)."""
    return {
        gate: sorted(r for r in CONSOLE_ROLES if principal_passes(_role_identity(r), gate))
        for gate in sorted(set(gates))
    }


def build_table(app: Any) -> dict[str, Any]:
    rows = build_rows(app)
    console_gates = {r["gate"] for r in rows if r["kind"] == KIND_CONSOLE}
    return {"schema": SCHEMA, "rows": rows, "gate_roles": gate_roles(console_gates)}


def canonical_json(table: dict[str, Any]) -> str:
    return json.dumps(table, sort_keys=True, indent=1, ensure_ascii=False) + "\n"


def table_version(table: dict[str, Any]) -> str:
    """Short content hash: it changes whenever a route is added, removed or regated."""
    return hashlib.sha256(canonical_json(table).encode("utf-8")).hexdigest()[:16]


def _cached_table(app: Any) -> dict[str, Any]:
    """The table of this process's app (its routes are fixed once it serves). 503 when it cannot be built."""
    cached = getattr(app.state, "role_table_w11", None)
    if cached is None:
        try:
            cached = build_table(app)
        except UnclassifiedRoute as exc:
            logger.error("role table: %s", exc)
            raise HTTPException(status_code=503, detail="The role table is incomplete on this appliance") from exc
        app.state.role_table_w11 = cached
    return cached


def caller_gates(principal: Identity, table: dict[str, Any]) -> list[str]:
    """The single gates of the table that the caller passes (never another role's view)."""
    atoms = {a for g in table["gate_roles"] for a in gate_atoms(g)} - {GATE_SESSION}
    return sorted(a for a in atoms if rbac.principal_has_required_role(principal, a))


@router.get("/api/user/permissions")
async def my_permissions(request: Request, principal: Identity = Depends(require_role("console"))) -> dict[str, Any]:
    """The caller's own gates, whether the caller is an API token, and the table version. Nothing else."""
    table = _cached_table(request.app)
    return {
        "table_version": table_version(table),
        "api_token": api_tokens.is_api_token_identity(principal),
        "gates": caller_gates(principal, table),
    }


def main() -> None:
    from .main import app

    print(canonical_json(build_table(app)), end="")


if __name__ == "__main__":
    main()
