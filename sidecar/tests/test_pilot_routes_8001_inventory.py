"""W1-E: every /pilot/* route is in the strict :8001 allowlist or needs a device token.

A new unauthenticated /pilot/ route would be reachable on the plain-HTTP enrol listener
(data :8010) without a device token. This inventory fails until it is either added to the
allowlist on purpose or depends on ``get_pilot_device``.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, FastAPI, WebSocket
from fastapi.routing import APIRoute, APIWebSocketRoute
from starlette.routing import Mount, WebSocketRoute

from sidecar.app import main as app_main
from sidecar.app.enrol_jwt_guard import enrol_http_always_allowed, strict_8001_allowed
from sidecar.app.pilot.routes import get_pilot_device


def _depends_on(dependant, target) -> bool:
    for dep in dependant.dependencies:
        if dep.call is target or _depends_on(dep, target):
            return True
    return False


def _api_routes(app: FastAPI):
    """(path, methods, dependant) for every API route, through included routers.

    FastAPI 0.139 (sidecar/requirements.txt) keeps ``include_router`` results as lazy
    ``_IncludedRouter`` entries in ``app.routes``; their effective contexts carry the full path.
    """
    for route in app.routes:
        if isinstance(route, APIRoute):
            yield route.path, set(route.methods or ()), route.dependant
        elif hasattr(route, "effective_route_contexts"):
            for ctx in route.effective_route_contexts():
                if isinstance(ctx.original_route, APIRoute):
                    yield ctx.path, set(ctx.methods or ()), ctx.dependant


def _unguarded_pilot_routes(app: FastAPI) -> list[tuple[str, str]]:
    bad: list[tuple[str, str]] = []
    for path, methods, dependant in _api_routes(app):
        if not path.startswith("/pilot/") or _depends_on(dependant, get_pilot_device):
            continue
        for method in sorted(methods):
            if enrol_http_always_allowed(path) or strict_8001_allowed(method, path):
                continue
            bad.append((method, path))
    return bad


def _pilot_routes(app: FastAPI) -> set[tuple[str, str]]:
    out: set[tuple[str, str]] = set()
    for path, methods, _dep in _api_routes(app):
        if path.startswith("/pilot/"):
            out.update((m, path) for m in methods)
    return out


def test_every_pilot_route_is_allowlisted_or_device_authenticated() -> None:
    assert _unguarded_pilot_routes(app_main.app) == []


def test_inventory_sees_the_pilot_surface() -> None:
    routes = _pilot_routes(app_main.app)
    # Guard against the walk silently matching nothing.
    for expected in (
        ("POST", "/pilot/enroll"),
        ("POST", "/pilot/heartbeat"),
        ("GET", "/pilot/desired-state"),
        ("POST", "/pilot/desired-state/ack"),
        ("POST", "/pilot/dlp/events"),
        ("POST", "/pilot/software/request"),
    ):
        assert expected in routes


def test_bootstrap_allowlist_entries_are_real_device_routes() -> None:
    """The bootstrap pair still authenticates the device; only enrol is token-free."""
    by_key = {}
    for path, methods, dependant in _api_routes(app_main.app):
        for m in methods:
            by_key[(m, path)] = dependant
    for key in (("GET", "/pilot/desired-state"), ("POST", "/pilot/desired-state/ack")):
        assert strict_8001_allowed(*key)
        assert _depends_on(by_key[key], get_pilot_device)
    assert not _depends_on(by_key[("POST", "/pilot/enroll")], get_pilot_device)


def test_new_unauthenticated_pilot_route_fails_inventory() -> None:
    probe = FastAPI()
    for r in app_main.app.routes:
        probe.router.routes.append(r)
    extra = APIRouter(prefix="/pilot")

    @extra.get("/new-thing")
    async def _new_thing() -> dict:
        return {}

    @extra.get("/new-guarded")
    async def _new_guarded(device: dict = Depends(get_pilot_device)) -> dict:
        return device

    probe.include_router(extra)
    assert _unguarded_pilot_routes(probe) == [("GET", "/pilot/new-thing")]


# ---------- Fix round 2 (P3-3): WebSocket routes and mounts ----------


def _non_http_pilot_entries(app: FastAPI) -> list[tuple[str, str]]:
    """WebSocket routes and mounts under /pilot: the HTTP inventory above cannot see their auth."""
    out: list[tuple[str, str]] = []

    def visit(route, path: str) -> None:
        if isinstance(route, (APIWebSocketRoute, WebSocketRoute)):
            if path.startswith("/pilot"):
                out.append(("websocket", path))
        elif isinstance(route, Mount):
            if path.startswith("/pilot"):
                out.append(("mount", path))

    for route in app.routes:
        if hasattr(route, "effective_route_contexts"):
            for ctx in route.effective_route_contexts():
                # Included WebSocket routes leave ctx.path empty; the starlette route has it.
                path = ctx.path or getattr(ctx.starlette_route, "path", "") or ""
                visit(ctx.original_route, path)
        else:
            visit(route, getattr(route, "path", ""))
    return out


def test_no_pilot_websocket_or_mount_today() -> None:
    assert _non_http_pilot_entries(app_main.app) == []


def test_new_pilot_websocket_or_mount_fails_inventory() -> None:
    probe = FastAPI()
    for r in app_main.app.routes:
        probe.router.routes.append(r)
    extra = APIRouter(prefix="/pilot")

    @extra.websocket("/stream")
    async def _stream(ws: WebSocket) -> None:
        await ws.close()

    probe.include_router(extra)
    probe.mount("/pilot/static", FastAPI())
    assert sorted(_non_http_pilot_entries(probe)) == [("mount", "/pilot/static"), ("websocket", "/pilot/stream")]
