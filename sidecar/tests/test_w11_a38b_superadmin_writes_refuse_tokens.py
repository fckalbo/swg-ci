"""W11 A38b (CTO ruling W11 role table #10): superadmin writes refuse console API tokens.

A console route whose gate is superadmin (every atom) and whose method is not GET refuses a console API
token (``Authorization: Bearer amst_...``), unless ``role_table.SUPERADMIN_WRITE_TOKEN_ALLOWED`` lists it with
a reason naming the real caller's file:line. That list is empty: no caller sends a console API token to any
of the 51 (A38b report, section 2; the two the release line added: the console alone, adminApi.js:942 and
:948). The refusal is ``api_tokens.TOKEN_INTERACTIVE_ONLY_ROUTES``: exact
(method, path template) pairs, compiled with Starlette's ``compile_path`` (the router's syntax), next to the
W4-U prefixes, which are unchanged. ``admin_identity`` refuses before the token is looked up.

* The table: the 51 rows are ``tokens: refused``; a new token-allowed superadmin write fails the table and
  passes once listed with a reason (toy app); an entry needs a file:line reason and must be a token-allowed
  superadmin write.
* The matcher: the method must match; ``{param}`` is one segment; a trailing slash is handled by the router
  (a redirect to the exact path, which refuses; or 405 where another method's route takes the path; or the
  entry's own ``{name:path}`` route, which refuses); every entry is a registered route and matches no other.
* Behaviour, every handler stubbed (no handler body runs): a superadmin token gets 403 "interactive" on each of
  the 51 from the real dependency, with no Mongo, Redis, file or trail change; a signed-in superadmin (session
  cookie, second step) reaches the stub of each; the GETs on the same paths and the neighbours a path prefix
  would have caught still admit a token whose role passes their gate.
* The release line (programme/r1.1.0 e4989687d): W9-5b part 4's two superadmin writes are exact entries (a
  superadmin token 403, a session reaches the handler); W8 #360's ``PUT /api/admin/console/switch`` refuses a
  token on its handler's first line (console_switch.py:172) and is pinned as that, not an exact entry.
* M9: the app has no ``Mount``. The table would walk past one and the absolute templates would miss its
  prefixed paths (shown on a toy app), so a route object the two do not read fails until reviewed.
"""

from __future__ import annotations

import copy
import io
import tarfile
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlsplit

import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient
from fastapi.routing import APIRoute
from starlette.routing import Match, Route, compile_path

from sidecar.app import admin_rate_limit
from sidecar.app import api_tokens
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import rbac
from sidecar.app import role_table
from sidecar.app.ai_pack import gate as ai_gate_mod
from sidecar.app.auth import Identity
from sidecar.app.licensing import guard as licence_guard
from sidecar.app.modules import effective as modules_effective
from sidecar.app.totp_auth import totp_at
from sidecar.tests.fake_admin_users import account, as_user, login, session_env
from sidecar.tests.test_api_tokens import FakeApiTokens
from sidecar.tests.test_w11_a35_role_table import (
    STUB_HEADER,
    TOKEN_ROLES,
    _active_licence,
    _concrete,
    _mint_api_token,
    _owner,
    _stubbed_handlers,
)

SECRET = "JBSWY3DPEHPK3PXP"
INTERACTIVE = "This action requires an interactive console session"

# The 49 superadmin writes that accepted a superadmin API token at ec557bace (A35 snapshot: kind console,
# gate superadmin, method not GET, tokens allowed), plus the two W9-5b part 4 (#361) added on the release line
# (65442f213: tokens allowed there). All refused; none is in SUPERADMIN_WRITE_TOKEN_ALLOWED.
SUPERADMIN_WRITES: frozenset[tuple[str, str]] = frozenset(
    {
        ("PUT", "/admin/email/config"),
        ("PUT", "/admin/identity/broker"),
        ("DELETE", "/admin/identity/broker"),
        ("POST", "/admin/identity/broker/apply"),
        ("POST", "/admin/identity/broker/disable"),
        ("POST", "/admin/identity/broker/enable"),
        ("POST", "/admin/identity/broker/test"),
        ("POST", "/admin/identity/kerberos/configure"),
        ("POST", "/admin/identity/kerberos/keytab"),
        ("DELETE", "/admin/identity/kerberos/keytab"),
        ("POST", "/admin/identity/kerberos/rotate"),
        ("POST", "/admin/identity/kerberos/spnego-probe"),
        ("PUT", "/admin/license/activate"),
        ("DELETE", "/admin/license/activate"),
        ("POST", "/admin/license/clock/reset"),
        ("POST", "/admin/mail/chat"),
        ("DELETE", "/admin/mail/chat/{index}"),
        ("PUT", "/admin/mail/chat/{index}"),  # W9-5b part 4
        ("PUT", "/admin/mail/chat/{index}/privacy"),
        ("PUT", "/admin/mail/pagerduty"),
        ("DELETE", "/admin/mail/pagerduty"),
        ("POST", "/admin/mail/pagerduty/test"),  # W9-5b part 4
        ("PUT", "/admin/mail/settings"),
        ("PUT", "/admin/mail/snmp"),
        ("PUT", "/admin/mail/sync"),
        ("POST", "/admin/models/{model_name}/import"),
        ("POST", "/admin/models/{model_name}/reload"),
        ("POST", "/admin/network/apply"),
        ("POST", "/admin/network/confirm"),
        ("POST", "/admin/network/rollback"),
        ("PUT", "/admin/network/client-gateway"),
        ("PUT", "/admin/network/desired"),
        ("PUT", "/admin/network/internet-check"),
        ("DELETE", "/admin/network/internet-check"),
        ("POST", "/admin/network/internet-check/test"),
        ("PUT", "/admin/network/intranet-cidrs"),
        ("PUT", "/admin/notifications/shared"),
        ("DELETE", "/admin/notifications/shared/{doc_id:path}"),
        ("PUT", "/admin/preferences/admin-ui/name"),
        ("POST", "/admin/preferences/ssh/bundle"),
        ("POST", "/admin/scripts/{script_name}"),
        ("POST", "/admin/scripts/{script_name}/run"),
        ("POST", "/admin/selftest/run"),
        ("PUT", "/api/admin/dashboard/defaults/{role}"),
        ("POST", "/api/dashboard/disk-grow"),
        ("POST", "/api/logs/delete"),
        ("POST", "/api/logs/loki/purge"),
        ("PUT", "/api/v1/admin/identity/console-role-map"),
        ("DELETE", "/api/v1/admin/identity/console-role-map"),
        ("PUT", "/api/v1/admin/scan/settings"),
        ("PUT", "/api/v1/security/casb/access-mode"),
    }
)

# W11 slice 4 (T-R-02): person and group web rules are written at the console only. Their gate is
# policy_editor, not superadmin, so they are not among the 51; they share the exact-entry list.
# Round 2b: the D1 acknowledge (gate admin) is a console-only write too.
IDENTITY_RULE_WRITES: frozenset[tuple[str, str]] = frozenset(
    {
        ("POST", "/api/v1/identity/rules"),
        ("PATCH", "/api/v1/identity/rules/{rule_id}"),
        ("DELETE", "/api/v1/identity/rules/{rule_id}"),
        ("POST", "/api/v1/identity/rules/{rule_id}/acknowledge"),
    }
)
# W10 A9 (B-124), at the W10 merge turn: CA stage, confirm and abort became superadmin writes after A38b.
# They are exact entries too (test_w10_ca_rotation_refuses_tokens.py), not among the 51.
W10_CA_ROTATION_WRITES: frozenset[tuple[str, str]] = frozenset(
    {
        ("POST", "/admin/certificates/ca/rotate/start"),
        ("POST", "/admin/certificates/ca/rotate/confirm"),
        ("POST", "/admin/certificates/ca/rotate/abort"),
    }
)
EXACT_ENTRIES = SUPERADMIN_WRITES | IDENTITY_RULE_WRITES | W10_CA_ROTATION_WRITES

# The W4-U and earlier prefixes, as at the parent (ec557bace): A38b adds none.
PARENT_PREFIXES = (
    "/admin/users",
    "/admin/console-security",
    "/admin/api-tokens",
    "/api/auth/totp",
    "/api/auth/forced-password-change",
    "/api/user/change-password",
    "/admin/audit/incomplete",
    "/api/update/upload",
    "/api/update/verify",
    "/api/update/start",
    "/api/update/rollback",
    "/api/backup/",
)

# Path values that pass the routes' own path-parameter validation (a 422 would stop before the stub).
_PATH_VALUES = {"index": "0", "model_name": "edge_ai", "role": "auditor", "script_name": "walkprobe"}


def _probe(path: str) -> str:
    """A concrete path for a template, with values the route's own validation accepts."""
    out = path
    for name, value in _PATH_VALUES.items():
        out = out.replace("{" + name + "}", value)
    return _concrete(out)


def _tar_gz() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = b"walk"
        info = tarfile.TarInfo("walk.txt")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


# Valid inputs so that a caller who passes the gate reaches the stub (never a real handler), from each
# route's request model. A route not listed takes no body (or an optional one).
_WALK_IDP = "https://idp.walk.invalid"
_BODIES: dict[tuple[str, str], dict[str, Any]] = {
    ("PUT", "/admin/email/config"): {},  # EmailConfigPutRequest: every field has a default
    ("PUT", "/admin/identity/broker"): {
        "alias": "walk",
        "display_name": "Walk",
        "issuer": _WALK_IDP,
        "authorization_url": f"{_WALK_IDP}/auth",
        "token_url": f"{_WALK_IDP}/token",
        "jwks_url": f"{_WALK_IDP}/jwks",
        "client_id": "walk",
    },
    ("POST", "/admin/identity/kerberos/configure"): {},  # dict body
    ("PUT", "/admin/license/activate"): {"token": "w" * 32},
    ("POST", "/admin/license/clock/reset"): {"reason": "role-table walk probe"},
    ("POST", "/admin/mail/chat"): {},  # ChatChannelBody: every field optional
    ("PUT", "/admin/mail/chat/{index}"): {"id": "walk"},  # ReplaceChatChannelBody: the row id, the rest optional
    ("PUT", "/admin/mail/chat/{index}/privacy"): {"include_names": False},
    ("PUT", "/admin/mail/pagerduty"): {"routing_key": "walk"},
    ("PUT", "/admin/mail/settings"): {},
    ("PUT", "/admin/mail/snmp"): {},
    ("PUT", "/admin/mail/sync"): {},
    ("PUT", "/admin/network/client-gateway"): {"gateway_host": "walk.invalid"},
    ("PUT", "/admin/network/desired"): {"management": {"interface": "eth0", "dhcp4": True}},
    ("PUT", "/admin/network/internet-check"): {"tcp_targets": ["192.0.2.1:443"], "dns_name": "walk.invalid"},
    ("PUT", "/admin/network/intranet-cidrs"): {},
    ("PUT", "/admin/notifications/shared"): {},
    ("PUT", "/admin/preferences/admin-ui/name"): {},
    ("POST", "/admin/preferences/ssh/bundle"): {"bundle": "{}", "signature": "walk"},
    ("POST", "/admin/scripts/{script_name}"): {},
    ("POST", "/admin/scripts/{script_name}/run"): {},
    ("POST", "/api/logs/delete"): {
        "service": "walk",
        "start_time": "2026-12-01T00:00:00Z",
        "end_time": "2026-12-02T00:00:00Z",
    },
    ("POST", "/api/logs/loki/purge"): {},
    ("PUT", "/api/v1/admin/identity/console-role-map"): {"group": "Walk", "role": "auditor"},
    ("DELETE", "/api/v1/admin/identity/console-role-map"): {"group": "Walk"},
    ("PUT", "/api/v1/admin/scan/settings"): {},
    ("PUT", "/api/v1/security/casb/access-mode"): {"mode": "monitor"},
}
_KEYTAB = {"keytab": ("walk.keytab", b"walk", "application/octet-stream")}
_FILES: dict[tuple[str, str], dict[str, tuple[str, bytes, str]]] = {
    ("POST", "/admin/models/{model_name}/import"): {"file": ("walk.tar.gz", _tar_gz(), "application/gzip")},
    ("POST", "/admin/identity/kerberos/keytab"): _KEYTAB,
    ("POST", "/admin/identity/kerberos/rotate"): _KEYTAB,
}
_FORMS: dict[tuple[str, str], dict[str, str]] = {
    ("POST", "/admin/identity/kerberos/keytab"): {"spn": "HTTP/walk.invalid@WALK.INVALID"},
    ("POST", "/admin/identity/kerberos/rotate"): {"spn": "HTTP/walk.invalid@WALK.INVALID"},
}


def _kwargs(method: str, path: str) -> dict[str, Any]:
    key = (method, path)
    kw: dict[str, Any] = {}
    if key in _FILES:
        kw["files"] = _FILES[key]
        kw["data"] = _FORMS.get(key, {})
    elif key in _BODIES:
        kw["json"] = _BODIES[key]
    return kw


def _exact_match(method: str, path: str) -> bool:
    """Refused by an exact entry, not by a W4-U prefix."""
    return api_tokens.route_requires_interactive_session(method, path) and not (
        api_tokens.path_requires_interactive_session(path)
    )


def _table() -> dict[str, Any]:
    return role_table.build_table(app_main.app)


def _rows() -> dict[tuple[str, str], dict[str, Any]]:
    return {(r["method"], r["path"]): r for r in _table()["rows"]}


# --- the lists and the table ----------------------------------------------------------------------------


def test_the_exact_entries_are_the_51_superadmin_writes_and_no_prefix_was_added() -> None:
    assert api_tokens.TOKEN_INTERACTIVE_ONLY_ROUTES == EXACT_ENTRIES
    assert len(SUPERADMIN_WRITES) == 51
    assert api_tokens.TOKEN_INTERACTIVE_ONLY_PREFIXES == PARENT_PREFIXES
    for method, path in sorted(SUPERADMIN_WRITES):
        # Refused by the exact entry, never by a prefix.
        assert not api_tokens.path_requires_interactive_session(_probe(path)), (method, path)
        assert _exact_match(method, _probe(path)), (method, path)


def test_every_exact_entry_is_a_registered_route_and_matches_no_other() -> None:
    registered = {(m, p) for m, p, _d, _e in role_table.iter_api_routes(app_main.app)}
    assert not EXACT_ENTRIES - registered, f"dead entries: {sorted(EXACT_ENTRIES - registered)}"
    others = {}
    for method, path in sorted(registered):
        for probe in {_probe(path), _concrete(path)}:
            if _exact_match(method, probe) != ((method, path) in EXACT_ENTRIES):
                others[f"{method} {path}"] = probe
    assert not others, f"an exact entry matches another route (or misses its own): {others}"


def test_the_51_rows_refuse_tokens_and_no_superadmin_write_accepts_one() -> None:
    rows = _rows()
    for key in sorted(SUPERADMIN_WRITES):
        assert rows[key]["kind"] == role_table.KIND_CONSOLE, key
        assert rows[key]["gate"] == "superadmin", key
        assert rows[key]["tokens"] == role_table.TOKENS_REFUSED, key
    allowed_writes = [
        k
        for k, r in rows.items()
        if r["kind"] == role_table.KIND_CONSOLE
        and k[0] != "GET"
        and all(a == "superadmin" for a in role_table.gate_atoms(r["gate"]))
        and r["tokens"] == role_table.TOKENS_ALLOWED
    ]
    assert allowed_writes == []
    assert role_table.SUPERADMIN_WRITE_TOKEN_ALLOWED == {}


def _toy() -> FastAPI:
    toy = FastAPI()

    @toy.post("/admin/toy-superadmin-write")
    async def write(_p: Identity = Depends(rbac.require_role("superadmin"))) -> dict:
        return {}

    @toy.get("/admin/toy-superadmin-read")
    async def read(_p: Identity = Depends(rbac.require_role("superadmin"))) -> dict:
        return {}

    @toy.put("/admin/toy-admin-write")
    async def admin_write(_p: Identity = Depends(rbac.require_role("admin"))) -> dict:
        return {}

    return toy


_TOY_WRITE = ("POST", "/admin/toy-superadmin-write")


def test_a_superadmin_write_nobody_classed_fails_the_table(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(role_table, "SUPERADMIN_WRITE_TOKEN_ALLOWED", {})
    with pytest.raises(role_table.UnclassifiedRoute, match="POST /admin/toy-superadmin-write: a superadmin write") as exc:
        role_table.build_rows(_toy())
    # Only the write: a superadmin read and an admin write need no entry.
    assert "toy-superadmin-read" not in str(exc.value) and "toy-admin-write" not in str(exc.value)


def test_a_listed_superadmin_write_with_a_reason_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        role_table,
        "SUPERADMIN_WRITE_TOKEN_ALLOWED",
        {_TOY_WRITE: "scripts/ops/toy-nightly.sh:12 posts this nightly with a console API token"},
    )
    rows = {(r["method"], r["path"]): r for r in role_table.build_rows(_toy())}
    assert rows[_TOY_WRITE]["gate"] == "superadmin"
    assert rows[_TOY_WRITE]["tokens"] == role_table.TOKENS_ALLOWED


@pytest.mark.parametrize("reason", ["", "   ", "a nightly job"])
def test_an_entry_needs_a_reason_with_the_callers_file_line(monkeypatch: pytest.MonkeyPatch, reason: str) -> None:
    monkeypatch.setattr(role_table, "SUPERADMIN_WRITE_TOKEN_ALLOWED", {_TOY_WRITE: reason})
    with pytest.raises(role_table.UnclassifiedRoute, match="must name the caller's file:line"):
        role_table.build_rows(_toy())


@pytest.mark.parametrize(
    "key",
    [
        ("GET", "/admin/toy-superadmin-read"),  # a read
        ("PUT", "/admin/toy-admin-write"),  # not a superadmin gate
        ("PUT", "/admin/mail/settings"),  # already refused (an exact entry)
    ],
)
def test_a_stale_entry_fails_the_table(monkeypatch: pytest.MonkeyPatch, key: tuple[str, str]) -> None:
    app = app_main.app if key == ("PUT", "/admin/mail/settings") else _toy()
    allowed = {key: "scripts/ops/toy-nightly.sh:12 stale"}
    if app is not app_main.app:
        allowed[_TOY_WRITE] = "scripts/ops/toy-nightly.sh:12 posts this nightly"
    monkeypatch.setattr(role_table, "SUPERADMIN_WRITE_TOKEN_ALLOWED", allowed)
    with pytest.raises(role_table.UnclassifiedRoute, match="not a token-allowed superadmin write"):
        role_table.build_rows(app)


# --- the matcher ----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "method,path,refused",
    [
        ("PUT", "/admin/mail/settings", True),
        ("GET", "/admin/mail/settings", False),  # the method must match
        ("put", "/admin/mail/settings", False),  # as the router: methods compare exactly
        ("POST", "/admin/mail/settings", False),
        ("PUT", "/admin/mail/settingsx", False),  # no prefix match
        ("PUT", "/api/v1/security/casb/access-mode", True),
        ("GET", "/api/v1/security/casb/access-mode", False),
        ("POST", "/admin/scripts/x/run", True),
        ("POST", "/admin/scripts/x/y/run", False),  # {param} is one segment
        ("POST", "/admin/scripts//run", False),  # and never empty
        ("POST", "/admin/scripts/registry", True),  # the router sends it to POST /admin/scripts/{script_name}
        ("GET", "/admin/scripts/registry", False),
        ("DELETE", "/admin/notifications/shared/a/b", True),  # {name:path} is the rest
        ("POST", "/admin/network/apply/", False),  # the router redirects it (see the behaviour test)
        ("PUT", "/api/admin/dashboard/defaults/auditor", True),
        ("GET", "/admin/models/edge_ai/export", False),
    ],
)
def test_the_matcher_follows_the_router(method: str, path: str, refused: bool) -> None:
    assert api_tokens.route_requires_interactive_session(method, path) is refused
    owners = [t for m, t in SUPERADMIN_WRITES if m == method and compile_path(t)[0].match(path)]
    assert bool(owners) is refused, owners


# --- behaviour (every handler stubbed) ------------------------------------------------------------------


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[dict[str, Any]]:
    monkeypatch.setattr(config_mod, "ADMIN_TWO_STEP_SIGNIN", True)
    owners = [account(_owner(r), [r], auth_changed_at=0, auth_epoch=0) for r in TOKEN_ROLES]
    redis, users, audit, _inbox = session_env(
        monkeypatch, tmp_path, [account("root", ["superadmin"], totp_secret=SECRET), *owners]
    )
    store = FakeApiTokens()
    monkeypatch.setattr(
        database_mod, "authenticated_collection", lambda name: store if name == "api_tokens" else None
    )
    # As the A35 walk: module gates, AI guard, W8 console and licence open; the write limit raised.
    monkeypatch.setattr(modules_effective, "registry_available", lambda: False)
    monkeypatch.setattr(ai_gate_mod, "ai_guard_available", lambda: True)
    monkeypatch.setenv(config_mod.CONSOLE_W8_FLAG, "1")
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", False)
    monkeypatch.setattr(admin_rate_limit, "ADMIN_WRITE_LIMIT_PER_MIN", 10**9)
    app_main.app.dependency_overrides[licence_guard.get_license_context] = _active_licence
    tokens = {r: {"Authorization": f"Bearer {_mint_api_token(store, r)}"} for r in TOKEN_ROLES}
    try:
        with TestClient(app_main.app, raise_server_exceptions=False) as client:
            st, sid = login(client, "root", totp_code=totp_at(SECRET))
            assert st == 200 and sid, st
            yield {
                "client": client,
                "sid": sid,
                "tokens": tokens,
                "store": store,
                "redis": redis,
                "users": users,
                "audit": audit,
                "tmp_path": tmp_path,
            }
    finally:
        app_main.app.dependency_overrides.pop(licence_guard.get_license_context, None)


def _state(env: dict[str, Any]) -> tuple[Any, ...]:
    r = env["redis"]
    files = sorted(str(p.relative_to(env["tmp_path"])) for p in env["tmp_path"].rglob("*"))
    return (
        copy.deepcopy((r.kv, r.sets, r.hashes, r.streams, r.lists)),
        len(env["audit"].rows),
        copy.deepcopy(env["store"].docs),
        copy.deepcopy(env["users"].docs),
        files,
    )


def _token_call(client: TestClient, method: str, path: str, headers: dict[str, str], **kw: Any):
    client.cookies.clear()
    return client.request(method, path, headers=dict(headers), **kw)


def test_a_superadmin_token_is_refused_on_each_write_and_nothing_changes(env) -> None:
    client, hdr = env["client"], env["tokens"]["superadmin"]
    before = _state(env)
    wrong: list[str] = []
    with _stubbed_handlers(app_main.app, set()) as ran:
        for method, path in sorted(SUPERADMIN_WRITES):
            n = len(ran)
            r = _token_call(client, method, _probe(path), hdr, **_kwargs(method, path))
            if r.status_code != 403 or r.json().get("detail") != INTERACTIVE:
                wrong.append(f"{method} {path}: {r.status_code} {r.text[:120]}")
            if len(ran) != n:
                wrong.append(f"{method} {path}: a handler ran")
    assert not wrong, wrong
    # No Redis key, trail row, token use (refused before the lookup), account or file changed.
    assert _state(env) == before
    assert all(d.get("last_used_at") is None for d in env["store"].docs.values())


def test_a_signed_in_superadmin_still_reaches_each_write(env) -> None:
    client, sid = env["client"], env["sid"]
    trail = len(env["audit"].rows)
    wrong: list[str] = []
    with _stubbed_handlers(app_main.app, set()) as ran:
        for method, path in sorted(SUPERADMIN_WRITES):
            n = len(ran)
            r = as_user(client, sid, method, _probe(path), **_kwargs(method, path))
            if r.status_code != 200 or r.headers.get(STUB_HEADER) != path:
                wrong.append(f"{method} {path}: {r.status_code} {r.headers.get(STUB_HEADER)} {r.text[:160]}")
            elif ran[n:] != [("stub", path)]:
                wrong.append(f"{method} {path}: ran {ran[n:]}")
    assert not wrong, wrong
    assert len(env["audit"].rows) == trail  # the stubs write nothing


def _router_match(method: str, path: str) -> tuple[str, str | None]:
    """What the router does with (method, path): ("full", template), ("partial", None) (405) or ("none", None).

    The outcome is the router's own ``matches``; the template (FastAPI keeps included routers lazily, so the
    matching object is the router) is the registered route of that method whose compiled template matches."""
    scope = {"type": "http", "method": method, "path": path, "root_path": ""}
    partial = False
    for route in app_main.app.router.routes:
        match, _child = route.matches(scope)
        if match == Match.FULL:
            templates = [
                p
                for m, p, _d, _e in role_table.iter_api_routes(app_main.app)
                if m == method and compile_path(p)[0].match(path)
            ]
            return "full", templates[0] if len(templates) == 1 else None
        partial = partial or match == Match.PARTIAL
    return ("partial", None) if partial else ("none", None)


def test_a_trailing_slash_is_handled_as_the_router_does(env) -> None:
    client, hdr = env["client"], env["tokens"]["superadmin"]
    wrong: list[str] = []
    outcomes: dict[str, set[tuple[str, str]]] = {"full": set(), "partial": set(), "none": set()}
    with _stubbed_handlers(app_main.app, set()) as ran:
        for method, path in sorted(SUPERADMIN_WRITES):
            exact = _probe(path)
            slashed = exact + "/"
            r = _token_call(client, method, slashed, hdr, follow_redirects=False, **_kwargs(method, path))
            outcome, template = _router_match(method, slashed)
            outcomes[outcome].add((method, path))
            if outcome == "full":  # e.g. {name:path} takes the slash: it must be an entry, and refuse
                if (method, template) not in SUPERADMIN_WRITES or r.status_code != 403:
                    wrong.append(f"{method} {slashed}: routed to {template}, {r.status_code}, want an entry and 403")
                continue
            if outcome == "partial":  # another method's route takes the path: 405, nothing runs
                if r.status_code != 405:
                    wrong.append(f"{method} {slashed}: {r.status_code}, want 405 (the router's partial match)")
                continue
            if r.status_code != 307 or urlsplit(r.headers.get("location", "")).path != exact:
                wrong.append(f"{method} {slashed}: {r.status_code} {r.headers.get('location')}, want 307 to {exact}")
                continue
            again = _token_call(client, method, exact, hdr, **_kwargs(method, path))
            if again.status_code != 403:
                wrong.append(f"{method} {exact} after the redirect: {again.status_code}")
        # The path the dependency reads is the router's: an encoded '#' in a segment is still that route.
        enc = _token_call(client, "PUT", "/admin/mail/chat/0%23x/privacy", hdr, json={"include_names": False})
        if enc.status_code != 403:
            wrong.append(f"PUT /admin/mail/chat/0%23x/privacy: {enc.status_code}")
        q = _token_call(client, "POST", "/admin/network/apply?walk=1", hdr)
        if q.status_code != 403:
            wrong.append(f"POST /admin/network/apply?walk=1: {q.status_code}")
        assert not [kind for kind, _p in ran if kind == "stub"], ran
    assert not wrong, wrong
    # Today: one entry's own {name:path} route takes the slash; one slashed path is another method's route
    # (405); the router redirects the other 49 (47, and the two W9-5b part 4 added).
    assert outcomes["full"] == {("DELETE", "/admin/notifications/shared/{doc_id:path}")}
    assert outcomes["partial"] == {("PUT", "/admin/notifications/shared")}
    assert len(outcomes["none"]) == 49


def _neighbours(rows: dict[tuple[str, str], dict[str, Any]]) -> list[tuple[str, str]]:
    """Other routes on the same paths, and the routes a path prefix of an entry would also have caught."""
    literals = {p.split("{", 1)[0].rstrip("/") for _m, p in SUPERADMIN_WRITES}
    return sorted(
        k
        for k, r in rows.items()
        if k not in SUPERADMIN_WRITES
        and r["kind"] == role_table.KIND_CONSOLE
        and any(_concrete(k[1]).startswith(lit) for lit in literals)
        and not api_tokens.path_requires_interactive_session(_concrete(k[1]))
    )


def test_reads_and_neighbours_still_admit_a_token_whose_role_passes(env) -> None:
    client, tokens = env["client"], env["tokens"]
    table = _table()
    rows = {(r["method"], r["path"]): r for r in table["rows"]}
    near = _neighbours(rows)
    assert ("GET", "/admin/mail/settings") in near and ("GET", "/api/v1/security/casb/access-mode") in near
    wrong: list[str] = []
    with _stubbed_handlers(app_main.app, set()):
        for method, path in near:
            row = rows[(method, path)]
            if row["tokens"] != role_table.TOKENS_ALLOWED:
                wrong.append(f"{method} {path}: table says tokens {row['tokens']}")
                continue
            passing = [r for r in TOKEN_ROLES if r in table["gate_roles"][row["gate"]]]
            role = min(passing, key=lambda r: api_tokens._ROLE_RANK[r])
            r = _token_call(client, method, _probe(path), tokens[role], **_kwargs(method, path))
            body_only = r.status_code == 422 and all(
                str(e.get("loc", ["?"])[0]) in ("body", "query", "path") for e in r.json().get("detail", [])
            )
            if not (r.status_code == 200 and r.headers.get(STUB_HEADER) == path) and not body_only:
                wrong.append(f"token:{role} {method} {path} (gate {row['gate']}): {r.status_code} {r.text[:120]}")
    assert not wrong, wrong


# --- the superadmin writes the release line added (programme/r1.1.0 e4989687d) --------------------------

_LINE_EXACT = (("PUT", "/admin/mail/chat/{index}"), ("POST", "/admin/mail/pagerduty/test"))  # W9-5b part 4
_SWITCH = ("PUT", "/api/admin/console/switch")  # W8 #360: refused on the handler's first line (console_switch.py:172)
_SWITCH_BODY = {"on": False}


def test_the_line_added_superadmin_writes_refuse_tokens_in_the_table() -> None:
    rows = _rows()
    for method, path in _LINE_EXACT:
        assert (method, path) in SUPERADMIN_WRITES and _exact_match(method, _probe(path)), (method, path)
        assert rows[(method, path)]["gate"] == "superadmin", rows[(method, path)]
        assert rows[(method, path)]["tokens"] == role_table.TOKENS_REFUSED, rows[(method, path)]
    # The switch is refused by its own handler: no exact entry, and the table row says so.
    assert _SWITCH not in api_tokens.TOKEN_INTERACTIVE_ONLY_ROUTES
    assert role_table.HANDLER_CHECKS[_SWITCH].tokens_refused
    assert rows[_SWITCH] == {
        "check": "dependency+handler",
        "gate": "superadmin",
        "kind": role_table.KIND_CONSOLE,
        "method": "PUT",
        "path": "/api/admin/console/switch",
        "tokens": role_table.TOKENS_REFUSED,
    }


def test_the_line_added_superadmin_writes_refuse_a_superadmin_token_and_admit_a_session(env) -> None:
    client, hdr, sid = env["client"], env["tokens"]["superadmin"], env["sid"]
    before = _state(env)
    wrong: list[str] = []
    with _stubbed_handlers(app_main.app, {_SWITCH}) as ran:
        for method, path in (*_LINE_EXACT, _SWITCH):
            kw = {"json": _SWITCH_BODY} if (method, path) == _SWITCH else _kwargs(method, path)
            n = len(ran)
            r = _token_call(client, method, _probe(path), hdr, **kw)
            if r.status_code != 403 or r.json().get("detail") != INTERACTIVE:
                wrong.append(f"token {method} {path}: {r.status_code} {r.text[:120]}")
            # An exact entry refuses before any handler; the switch's real handler refuses on its first line.
            want = [("real", path)] if (method, path) == _SWITCH else []
            if ran[n:] != want:
                wrong.append(f"token {method} {path}: ran {ran[n:]}, want {want}")
        after = _state(env)
        # No Redis key, trail row, account or file changed (the switch's token was looked up, so its
        # last use moved: the token store is not compared).
        if (after[0], after[1], after[3], after[4]) != (before[0], before[1], before[3], before[4]):
            wrong.append("a token call changed Redis, the trail, an account or a file")
        for method, path in (*_LINE_EXACT, _SWITCH):
            kw = {"json": _SWITCH_BODY} if (method, path) == _SWITCH else _kwargs(method, path)
            n = len(ran)
            r = as_user(client, sid, method, _probe(path), **kw)
            if r.status_code != 200 or r.headers.get(STUB_HEADER) != path:
                wrong.append(f"session {method} {path}: {r.status_code} {r.headers.get(STUB_HEADER)} {r.text[:160]}")
            elif ran[n:] != [("stub", path)]:
                wrong.append(f"session {method} {path}: ran {ran[n:]}")
    assert not wrong, wrong


# --- M9 (A38b review, "Not verified"): no mount the exact entries and the table would miss ----------------

# A reviewed mount: its path, and why the refusal and the table still cover what it serves. Empty: none.
REVIEWED_MOUNTS: dict[str, str] = {}


def _unread_route_objects(app: FastAPI) -> list[tuple[str, str]]:
    """(type, path) of every route object neither the exact entries nor role_table.iter_api_routes read."""
    unread: list[tuple[str, str]] = []
    for route in app.routes:
        if isinstance(route, Route):  # APIRoute, or a plain Route (the API docs: role_table.iter_plain_routes)
            continue
        if hasattr(route, "effective_route_contexts"):  # an included router: the table reads its APIRoutes
            for ctx in route.effective_route_contexts():
                if not isinstance(ctx.original_route, APIRoute):
                    unread.append((type(ctx.original_route).__name__, str(getattr(ctx, "path", "?"))))
            continue
        unread.append((type(route).__name__, str(getattr(route, "path", "?"))))
    return unread


def test_the_app_has_no_mount_the_exact_entries_and_the_table_would_miss() -> None:
    unread = _unread_route_objects(app_main.app)
    assert [u for u in unread if u[1] not in REVIEWED_MOUNTS] == [], (
        f"route objects the role table walks past and the exact entries cannot match: {unread}. A Mount serves "
        "its paths under a prefix that no absolute template in api_tokens.TOKEN_INTERACTIVE_ONLY_ROUTES matches; "
        "teach the refusal and role_table about it, then list it in REVIEWED_MOUNTS with the reason."
    )
    assert REVIEWED_MOUNTS == {}


def test_a_mount_is_what_the_guard_is_for() -> None:
    sub = FastAPI()

    @sub.post("/admin/mail/chat")
    async def write(_p: Identity = Depends(rbac.require_role("superadmin"))) -> dict:
        return {}

    @sub.get("/where")
    async def where(request: Request) -> dict:
        return {"path": request.url.path}

    toy = FastAPI()
    toy.mount("/v2", sub)
    # The table walks past the mount: the write gets no row, and the guard sees it.
    walked = {(m, p) for m, p, _d, _e in role_table.iter_api_routes(toy)}
    assert ("POST", "/admin/mail/chat") not in walked and ("POST", "/v2/admin/mail/chat") not in walked
    assert ("Mount", "/v2") in _unread_route_objects(toy)
    # The path the refusal reads keeps the prefix, which the absolute template does not match.
    with TestClient(toy) as c:
        assert c.get("/v2/where").json() == {"path": "/v2/where"}
    assert api_tokens.route_requires_interactive_session("POST", "/admin/mail/chat")
    assert not api_tokens.route_requires_interactive_session("POST", "/v2/admin/mail/chat")
