"""W8 console switch (Wave 6 release, founder ruling "Keep it, hidden").

One server-side setting, ``SWG_CONSOLE_W8``, read at call time like ``SWG_AGENT_LINUX_RELEASED``
(pilot/agent_package.py), off by default. Off: the routes that exist only for the W8 console answer 404
exactly as an unknown path does, before any role check (as if absent). On: they answer as today.
Everything that fixed a real gate or honesty issue (scoped inbox, console preferences, #322, P4) is
not switched. The console learns the state from ``GET /api/user/console`` (require_role("console")).

Lists below are literal on purpose: a route that starts or stops being switched must change this file.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app.admin_identity import get_admin_identity
from sidecar.app.auth import Identity
from sidecar.app.notifications import inbox
from sidecar.tests.test_directory_reconcile import ad  # noqa: F401 (fixture used by test_w8c_bell)
from sidecar.tests.test_w8c_bell import _seed, db, no_sync  # noqa: F401 (fixtures)
from sidecar.tests.test_w8c_dashboard_layout import env  # noqa: F401 (fixture)
from sidecar.tests.test_w8c_dashboard_registry import app_routes  # noqa: F401 (fixture)

REPO = Path(__file__).resolve().parents[2]
FLAG = "SWG_CONSOLE_W8"

LAYOUT = {"dashboards": [{"id": "main", "name": "Main", "widgets": [{"id": "health.strip", "size": "L", "order": 0}]}],
          "active": "main"}

# (method, path as mounted, path to call, json body or None) — W8-only routes, switched.
SWITCHED: list[tuple[str, str, str, Any]] = [
    ("GET", "/api/user/dashboard", "/api/user/dashboard", None),                       # W8C-2 layout store
    ("PUT", "/api/user/dashboard", "/api/user/dashboard", LAYOUT),                     # W8C-2 layout store
    ("DELETE", "/api/user/dashboard", "/api/user/dashboard", None),                    # W8C-2 layout store
    ("GET", "/api/user/dashboard/catalog", "/api/user/dashboard/catalog", None),       # W8C-2 widget catalog
    ("PUT", "/api/admin/dashboard/defaults/{role}", "/api/admin/dashboard/defaults/auditor", LAYOUT),  # W8C-2
    ("GET", "/api/dashboard/trends/meta", "/api/dashboard/trends/meta", None),         # W8C-3 trends
    ("GET", "/api/dashboard/trends/{chart}", "/api/dashboard/trends/traffic", None),   # W8C-3 trends
    ("GET", "/api/dashboard/top-subjects", "/api/dashboard/top-subjects", None),       # W8C-3 top.users widget
    ("POST", "/api/dashboard/subjects/{code}/reveal", "/api/dashboard/subjects/U-NONE/reveal", {"reason": "check"}),
    ("GET", "/admin/notifications/inbox/{item_id}", "/admin/notifications/inbox/am:disk", None),  # W8C-4 /alerts?item=
]

# Kept with the switch off (not W8 features): (method, mounted path, why).
KEPT: list[tuple[str, str, str]] = [
    ("GET", "/admin/notifications/inbox", "W8C-1 server-scoped inbox: a gate fix, read by the old bell too"),
    ("GET", "/admin/notifications/inbox/summary", "W8C-1 scoped bell backend (console gate, read-only)"),
    ("POST", "/admin/notifications/inbox/read-all", "W8C-1 personal read-all (scoped)"),
    ("POST", "/admin/notifications/inbox/{item_id}/read", "W8C-1 personal read mark (scoped)"),
    ("POST", "/admin/notifications/inbox/{item_id}/unread", "W8C-1 personal unread mark (scoped)"),
    ("POST", "/admin/notifications/inbox/{item_id}/snooze", "W8C-1 personal snooze (scoped)"),
    ("DELETE", "/admin/notifications/inbox/{item_id}/snooze", "W8C-1 personal unsnooze (scoped)"),
    ("POST", "/admin/notifications/inbox/{item_id}/ack", "admin acknowledge (pre-W8)"),
    ("POST", "/admin/notifications/inbox/{item_id}/close", "admin close (pre-W8)"),
    ("GET", "/api/user/preferences", "console gate for preferences (round 3 gate fix)"),
    ("PUT", "/api/user/preferences", "console gate for preferences (round 3 gate fix)"),
    ("PUT", "/api/user/change-password", "personal password change (pre-W8)"),
    ("GET", "/api/user/console", "the switch state itself"),
    ("GET", "/api/user/permissions", "W11 A35 the caller's own gates"),
]


def _routers_app() -> FastAPI:
    from sidecar.app import console_switch, dashboard_trends
    from sidecar.app.dashboard import routes as dash_routes
    from sidecar.app.notifications import routes as notif_routes

    app = FastAPI()
    app.include_router(dash_routes.router)
    app.include_router(dashboard_trends.router)
    app.include_router(notif_routes.router)
    app.include_router(console_switch.router)
    return app


def _client(roles: list[str] | None, user: str = "ana") -> TestClient:
    app = _routers_app()
    if roles is not None:
        app.dependency_overrides[get_admin_identity] = lambda: Identity(
            tenant_id="global", user_id=user, claims={}, roles=list(roles)
        )
    return TestClient(app)


def _no_stored_value(monkeypatch: pytest.MonkeyPatch) -> None:
    """W8 slice 2: the runtime setting is readable and holds nothing, so the environment default applies
    (test_w8_switch_runtime.py covers the stored value, Redis down and malformed values)."""
    from sidecar.app import console_switch

    async def _none() -> None:
        return None

    monkeypatch.setattr(console_switch, "_get_stored", _none)


def _off(monkeypatch: pytest.MonkeyPatch) -> None:
    _no_stored_value(monkeypatch)
    monkeypatch.delenv(FLAG, raising=False)


def _on(monkeypatch: pytest.MonkeyPatch) -> None:
    _no_stored_value(monkeypatch)
    monkeypatch.setenv(FLAG, "1")


def _call(c: TestClient, method: str, path: str, body: Any):
    return c.request(method, path, json=body) if body is not None else c.request(method, path)


# --------------------------------------------------------------------------- the setting


@pytest.mark.parametrize("value", [None, "", "0", "false", "no", "off", "2", "enabled"])
def test_flag_is_off_unless_set_like_the_linux_release_flag(monkeypatch, value) -> None:
    if value is None:
        monkeypatch.delenv(FLAG, raising=False)
    else:
        monkeypatch.setenv(FLAG, value)
    assert config_mod.console_w8_enabled() is False


@pytest.mark.parametrize("value", ["1", "true", "yes", " TRUE "])
def test_flag_on_values(monkeypatch, value) -> None:
    monkeypatch.setenv(FLAG, value)
    assert config_mod.console_w8_enabled() is True


def test_flag_is_read_at_call_time(monkeypatch) -> None:
    _off(monkeypatch)
    assert config_mod.console_w8_enabled() is False
    _on(monkeypatch)
    assert config_mod.console_w8_enabled() is True
    assert config_mod.CONSOLE_W8_FLAG == FLAG


# --------------------------------------------------------------------------- off: absent


@pytest.mark.parametrize("roles", [["superadmin"], ["helpdesk"], ["soc_analyst"], ["viewer"], None])
@pytest.mark.parametrize("method,mounted,path,body", SWITCHED, ids=[f"{m} {p}" for m, p, _, _ in SWITCHED])
@pytest.mark.asyncio
async def test_switched_route_is_404_as_if_absent_when_off(
    monkeypatch, env, db, no_sync, roles, method, mounted, path, body
) -> None:
    _off(monkeypatch)
    await _seed(db)
    with _client(roles) as c:
        unknown = c.request(method, "/api/no-such-route-at-all")
        r = _call(c, method, path, body)
    assert r.status_code == 404, (method, path, r.text)
    assert unknown.status_code == 404
    assert r.json() == unknown.json() == {"detail": "Not Found"}


# --------------------------------------------------------------------------- on: as today


@pytest.mark.parametrize("method,mounted,path,body", SWITCHED, ids=[f"{m} {p}" for m, p, _, _ in SWITCHED])
@pytest.mark.asyncio
async def test_switched_route_answers_when_on(monkeypatch, env, db, no_sync, method, mounted, path, body) -> None:
    _on(monkeypatch)
    await _seed(db)
    if path.startswith("/api/dashboard/trends/"):
        # The bell's Mongo fake has no aggregate(): the chart then says "unavailable" (its own answer).
        # Prometheus unreachable too (another module may leave a MagicMock client behind).
        import httpx

        from sidecar.app import classifier, dashboard_trends, database

        class _NoProm:
            async def get(self, *_a, **_k):
                raise httpx.ConnectError("prometheus not here")

        monkeypatch.setattr(database, "mongo_collection", None)
        monkeypatch.setattr(classifier, "http_client", _NoProm())
        dashboard_trends._reset_caches()
    subjects = mounted in ("/api/dashboard/top-subjects", "/api/dashboard/subjects/{code}/reveal")
    if subjects:
        _pin_subject_reads(monkeypatch)
    with _client(["superadmin"], user="root") as c:
        r = _call(c, method, path, body)
    # The route is there: it answers with its own result or refusal, never the "no such route" 404.
    assert r.json() != {"detail": "Not Found"}, (method, path, r.status_code, r.text)
    if mounted == "/api/dashboard/top-subjects":
        assert r.status_code == 200, r.text
        assert r.json()["items"] == [] and r.json()["source"] == "database"
    elif mounted == "/api/dashboard/subjects/{code}/reveal":
        assert r.status_code == 404, r.text
        assert r.json() == {"detail": "no subject with this code in this window today"}


class _EmptyAggregate:
    """Pinned Mongo fake for the top-subjects / reveal reads: no blocks in the window."""

    def aggregate(self, _pipeline, **_kw):
        class _Cursor:
            async def to_list(self, length=None):
                return []

        return _Cursor()


def _pin_subject_reads(monkeypatch) -> None:
    """Set everything top-subjects / reveal read, so the answer does not depend on what an earlier test
    file left in ``database.mongo_collection`` (a SimpleNamespace in the full suite, None alone)."""
    from sidecar.app import config, dashboard_trends, database

    async def _days() -> int:
        return 30

    monkeypatch.setattr(database, "mongo_collection", _EmptyAggregate())
    monkeypatch.setattr(config, "JWT_SECRET_KEY", "w8-switch-test-pseudonym-material", raising=False)
    monkeypatch.setattr(dashboard_trends, "activity_retention_days", _days)
    dashboard_trends._reset_caches()


@pytest.mark.asyncio
async def test_on_layout_catalog_and_item_read_work_as_before(monkeypatch, env, db, no_sync) -> None:
    _on(monkeypatch)
    await _seed(db)
    with _client(["admin"]) as c:
        assert c.get("/api/user/dashboard").status_code == 200
        assert c.get("/api/user/dashboard/catalog").status_code == 200
        r = c.get("/admin/notifications/inbox/am:disk")
        assert r.status_code == 200 and r.json()["item"]["id"] == "am:disk"


@pytest.mark.parametrize("roles", [[], ["viewer"], ["dlp_partner"]])
def test_on_role_gates_unchanged_non_console_refused(monkeypatch, env, roles) -> None:
    _on(monkeypatch)
    with _client(roles) as c:
        assert c.get("/api/user/dashboard").status_code == 403
        assert c.get("/api/user/dashboard/catalog").status_code == 403
        assert c.get("/admin/notifications/inbox/am:disk").status_code == 403


def test_on_company_defaults_stay_superadmin_only(monkeypatch, env) -> None:
    _on(monkeypatch)
    with _client(["admin"]) as c:
        assert c.put("/api/admin/dashboard/defaults/auditor", json=LAYOUT).status_code == 403


# --------------------------------------------------------------------------- kept routes, both states


@pytest.mark.parametrize("state", ["off", "on"])
@pytest.mark.asyncio
async def test_kept_inbox_routes_and_gates_are_the_same_in_both_states(monkeypatch, db, no_sync, state) -> None:
    (_on if state == "on" else _off)(monkeypatch)
    await _seed(db)
    with _client(["soc_analyst"]) as c:
        listed = c.get("/admin/notifications/inbox")
        assert listed.status_code == 200
        assert {i["id"] for i in listed.json()["items"]} == {"auth.login_spray", "dlp:files_flagged"}
        assert c.get("/admin/notifications/inbox/summary").status_code == 200
        assert c.post("/admin/notifications/inbox/auth.login_spray/read").status_code == 200
        assert c.post("/admin/notifications/inbox/auth.login_spray/ack").status_code == 403
    with _client(["viewer"]) as c:
        assert c.get("/admin/notifications/inbox").status_code == 403
        assert c.get("/admin/notifications/inbox/summary").status_code == 403


# --------------------------------------------------------------------------- the state read


@pytest.mark.parametrize("state,want", [("off", False), ("on", True)])
@pytest.mark.parametrize("role", ["superadmin", "admin", "auditor", "policy_editor", "soc_analyst", "helpdesk"])
def test_console_state_read_by_every_console_role(monkeypatch, state, want, role) -> None:
    (_on if state == "on" else _off)(monkeypatch)
    with _client([role]) as c:
        r = c.get("/api/user/console")
    assert r.status_code == 200, r.text
    assert r.json() == {"w8": want}


@pytest.mark.parametrize("state", ["off", "on"])
@pytest.mark.parametrize("roles", [[], ["viewer"], ["dlp_partner"]])
def test_console_state_refuses_non_console_sessions(monkeypatch, state, roles) -> None:
    (_on if state == "on" else _off)(monkeypatch)
    with _client(roles) as c:
        assert c.get("/api/user/console").status_code == 403


# --------------------------------------------------------------------------- main app wiring


def _has_switch(dep) -> bool:
    if getattr(dep.call, "__qualname__", "") == "require_console_w8":
        return True
    return any(_has_switch(d) for d in dep.dependencies)


def _main_dependants() -> dict[tuple[str, str], Any]:
    from fastapi.routing import APIRoute

    from sidecar.app import main as app_main

    out: dict[tuple[str, str], Any] = {}
    for route in app_main.app.routes:
        if isinstance(route, APIRoute):
            for m in route.methods or ():
                out[(m, route.path)] = route.dependant
        elif hasattr(route, "effective_route_contexts"):
            for ctx in route.effective_route_contexts():
                if isinstance(ctx.original_route, APIRoute):
                    for m in ctx.methods or ():
                        out[(m, ctx.path)] = ctx.dependant
    return out


def test_main_app_switches_exactly_the_w8_only_routes() -> None:
    deps = _main_dependants()
    for method, mounted, _path, _body in SWITCHED:
        assert (method, mounted) in deps, f"{method} {mounted} not mounted"
        assert _has_switch(deps[(method, mounted)]), f"{method} {mounted} is not behind SWG_CONSOLE_W8"
    for method, mounted, why in KEPT:
        assert (method, mounted) in deps, f"{method} {mounted} not mounted ({why})"
        assert not _has_switch(deps[(method, mounted)]), f"{method} {mounted} must not be switched: {why}"
    switched = sorted(f"{m} {p}" for (m, p), d in deps.items() if _has_switch(d))
    assert switched == sorted(f"{m} {p}" for m, p, _, _ in SWITCHED)


def test_main_app_mounts_the_state_read_at_the_console_gate(app_routes) -> None:
    got = app_routes.get(("GET", "/api/user/console"))
    assert got is not None
    assert got["role"] == {"console"}


# --------------------------------------------------------------------------- release defaults


def test_lab_compose_passes_the_flag_to_the_control_sidecars_default_off() -> None:
    text = (REPO / "docker-compose.lab-appliance.yml").read_text(encoding="utf-8")
    for svc in ("sidecar-a", "sidecar-b"):
        m = re.search(rf"^  {svc}:\n(.*?)(?=^  [a-z0-9-]+:\n)", text, re.S | re.M)
        assert m, svc
        assert "      - SWG_CONSOLE_W8=${SWG_CONSOLE_W8:-0}\n" in m.group(1), svc


def test_no_release_file_turns_the_console_on_by_default() -> None:
    import subprocess

    tracked = subprocess.run(["git", "-C", str(REPO), "ls-files"], capture_output=True, text=True, check=True)
    names = tracked.stdout.splitlines()
    assert names, "git ls-files listed nothing: cannot check the release files"
    pick = re.compile(r"(^docker-compose[^/]*\.yml$|^compose/.*\.yml$|(^|/)Dockerfile[^/]*$|(^|/)\.env[^/]*$)")
    files = [REPO / n for n in names if pick.search(n)]
    assert any(f.name == "docker-compose.lab-appliance.yml" for f in files)
    seen = 0
    for path in files:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if FLAG not in line or line.lstrip().startswith("#"):
                continue
            seen += 1
            assert "${SWG_CONSOLE_W8:-0}" in line, f"{path.relative_to(REPO)}: {line.strip()}"
    assert seen == 2  # sidecar-a and sidecar-b in the lab compose


# --------------------------------------------------------------------------- off = an unknown path, byte for byte
# CTO (round after 2fca4234): with the switch off, no method, body or content type may tell a switched
# route from a path that does not exist (FastAPI parses a body, and answers 405 for a wrong method, before
# any route dependency runs). Compared on the real app with its middleware, with and without a session.

HUGE = b'{"a":"' + b"x" * (2 * 1024 * 1024) + b'"}'
BODIES: list[tuple[str, bytes, str | None]] = [
    ("malformed-json", b"{not json", "application/json"),
    ("wrong-content-type", b"a=b&c=d", "application/x-www-form-urlencoded"),
    ("text-plain", b"hello", "text/plain"),
    ("empty-json", b"", "application/json"),
    ("no-body", b"", None),
    ("huge", HUGE, "application/json"),
]
METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]


def _main_client(session: bool) -> TestClient:
    from sidecar.app import main as app_main

    if session:
        app_main.app.dependency_overrides[get_admin_identity] = lambda: Identity(
            tenant_id="global", user_id="root", claims={}, roles=["superadmin"]
        )
    return TestClient(app_main.app, raise_server_exceptions=False)


def _unknown_twin(path: str) -> str:
    """A path that does not exist, under the same first segment (/api or /admin)."""
    return "/" + path.strip("/").split("/", 1)[0] + "/no-such-route-w8-twin"


def _shape(r) -> tuple[int, bytes, dict[str, str]]:
    return r.status_code, r.content, {k.lower(): v for k, v in r.headers.items()}


def _send(c: TestClient, method: str, path: str, body: bytes, ctype: str | None):
    headers = {"content-type": ctype} if ctype else {}
    return c.request(method, path, content=body or None, headers=headers)


@pytest.mark.parametrize("session", [False, True], ids=["no-session", "session"])
@pytest.mark.parametrize("method,mounted,path,_body", SWITCHED, ids=[f"{m} {p}" for m, p, _, _ in SWITCHED])
def test_off_switched_path_is_byte_identical_to_an_unknown_path(monkeypatch, session, method, mounted, path, _body) -> None:
    _off(monkeypatch)
    c = _main_client(session)
    twin = _unknown_twin(path)
    for m in METHODS:
        for name, body, ctype in BODIES:
            if m in ("GET", "HEAD", "OPTIONS") and name == "huge":
                continue
            for p in (path, path + "/"):
                got = _shape(_send(c, m, p, body, ctype))
                want = _shape(_send(c, m, twin, body, ctype))
                assert got == want, (m, p, name, got[0], want[0], got[1][:120], want[1][:120])
    assert _shape(_send(c, method, twin, b"", None))[0] == 404


KEPT_PROBES: list[tuple[str, str]] = [
    ("GET", "/admin/notifications/inbox"),
    ("GET", "/admin/notifications/inbox/summary"),
    ("POST", "/admin/notifications/inbox/read-all"),
    ("POST", "/admin/notifications/inbox/am:disk/read"),
    ("POST", "/admin/notifications/inbox/am:disk/unread"),
    ("POST", "/admin/notifications/inbox/am:disk/snooze"),
    ("DELETE", "/admin/notifications/inbox/am:disk/snooze"),
    ("POST", "/admin/notifications/inbox/am:disk/ack"),
    ("POST", "/admin/notifications/inbox/am:disk/close"),
    ("GET", "/api/user/preferences"),
    ("PUT", "/api/user/preferences"),
    ("PUT", "/api/user/change-password"),
    ("GET", "/api/user/console"),
    ("GET", "/api/user/permissions"),
]

# The personal / inbox surface the switch must never hide: every main-app route under these prefixes.
KEPT_PREFIXES = ("/admin/notifications/inbox", "/api/user/")


def _probe_mounted(path: str) -> str:
    return path.replace("/am:disk", "/{item_id}")


def test_kept_lists_match_the_real_kept_set() -> None:
    """Review P4: KEPT (wiring) and KEPT_PROBES (reached in both states) list every unswitched inbox / user route."""
    switched = {(m, p) for m, p, _, _ in SWITCHED}
    real = sorted(
        f"{m} {p}" for (m, p) in _main_dependants() if p.startswith(KEPT_PREFIXES) and (m, p) not in switched
    )
    assert sorted(f"{m} {p}" for m, p, _ in KEPT) == real
    assert sorted(f"{m} {_probe_mounted(p)}" for m, p in KEPT_PROBES) == real


@pytest.mark.parametrize("state", ["off", "on"])
@pytest.mark.parametrize("session", [False, True], ids=["no-session", "session"])
@pytest.mark.parametrize("method,path", KEPT_PROBES, ids=[f"{m} {p}" for m, p in KEPT_PROBES])
def test_kept_routes_are_reached_in_both_states(monkeypatch, state, session, method, path) -> None:
    (_on if state == "on" else _off)(monkeypatch)
    c = _main_client(session)
    r = _send(c, method, path, b"", None)
    twin = _send(c, method, _unknown_twin(path), b"", None)
    # The route answers for itself (data, refusal, 503 …), never as an unknown path.
    assert _shape(r) != _shape(twin), (method, path, r.status_code, r.text[:200])
    assert r.json() != {"detail": "Not Found"}, (method, path, r.status_code)


def test_on_switched_paths_are_reached_again(monkeypatch) -> None:
    _on(monkeypatch)
    c = _main_client(False)
    for method, _mounted, path, _body in SWITCHED:
        r = _send(c, method, path, b"", None)
        assert _shape(r) != _shape(_send(c, method, _unknown_twin(path), b"", None)), (method, path, r.status_code)


def test_gate_paths_are_exactly_the_switched_routes() -> None:
    from sidecar.app import console_switch

    assert sorted(console_switch.W8_ONLY_PATHS) == sorted({mounted for _m, mounted, _p, _b in SWITCHED})


def test_stored_size_counts_memoryview_bytes_not_items() -> None:
    """Review w8-s12 P4: a memoryview cast to 4-byte items must be measured in bytes."""
    from sidecar.app import console_switch as cs

    padded = b'{"on": true, "pad": "' + b"x" * (cs.MAX_STORED_BYTES * 2) + b'"}'
    padded += b" " * (-len(padded) % 4)
    wide = memoryview(padded).cast("I")
    assert len(wide) < cs.MAX_STORED_BYTES < wide.nbytes  # the old len() check would have let it through
    assert cs._stored_size(wide) == len(padded)
    assert cs._parse_stored(wide) is None
    small = b'{"on": true}'
    assert cs._stored_size(memoryview(small)) == len(small)
    assert cs._parse_stored(memoryview(small)) is True
