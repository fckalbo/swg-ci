"""W8 console switch (``SWG_CONSOLE_W8``, ``config.console_w8_enabled``), off by default.

- ``require_console_w8``: a router / route dependency on the routes that exist only for the W8 console
  (dashboard/routes.py, dashboard_trends.py, the single-alert read in notifications/routes.py). Off, they
  answer 404 ``{"detail": "Not Found"}`` exactly like an unknown path, before any role check.
- ``GET /api/user/console``: the state, for the Admin UI (any console role; no database read). Unknown
  or unreadable state is "off" in the UI (fail closed to the classic console).

Not switched (gate or honesty fixes, not W8 features): the scoped inbox and its personal routes, the
console gate on preferences, #322 and P4.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

from fastapi import APIRouter, Depends, HTTPException
from starlette.routing import compile_path

from . import config
from .auth import Identity
from .rbac import require_role

router = APIRouter(tags=["console"])

# The mounted path templates of the W8-only routes (literal; test_w8_console_switch.py SWITCHED).
W8_ONLY_PATHS: tuple[str, ...] = (
    "/api/user/dashboard",
    "/api/user/dashboard/catalog",
    "/api/admin/dashboard/defaults/{role}",
    "/api/dashboard/trends/meta",
    "/api/dashboard/trends/{chart}",
    "/api/dashboard/top-subjects",
    "/api/dashboard/subjects/{code}/reveal",
    "/admin/notifications/inbox/{item_id}",
)
# Where a hidden request is routed instead: a path no route has, so the router answers its own 404.
UNKNOWN_PATH = "/__console_w8_off__/not-found"


async def require_console_w8() -> None:
    """404 as if absent while the W8 console is off."""
    if not config.console_w8_enabled():
        raise HTTPException(status_code=404, detail="Not Found")


@router.get("/api/user/console")
async def console_state(principal: Identity = Depends(require_role("console"))) -> dict[str, bool]:
    """Whether this appliance serves the W8 console (``SWG_CONSOLE_W8``). Read-only."""
    _ = principal
    return {"w8": config.console_w8_enabled()}


def _route_paths(routes: Iterable[Any]) -> Iterable[str]:
    for route in routes:
        path = getattr(route, "path", None)
        if isinstance(path, str):
            yield path
        elif hasattr(route, "effective_route_contexts"):  # FastAPI keeps included routers lazily
            for ctx in route.effective_route_contexts():
                if isinstance(getattr(ctx, "path", None), str):
                    yield ctx.path


class ConsoleW8OffGate:
    """ASGI gate, innermost (before body parsing and method matching): with the switch off, a request to
    a W8-only path is routed to ``UNKNOWN_PATH``, so every method, body and content type gets exactly what
    a path that does not exist gets. Matched on the exact templates (and their trailing-slash form); a path
    that also matches a kept route (e.g. ``/admin/notifications/inbox/summary``) is left alone.
    """

    def __init__(self, app: Any, paths: Iterable[str] = W8_ONLY_PATHS) -> None:
        self.app = app
        self._switched = [compile_path(p)[0] for p in paths]
        self._switched_paths = frozenset(paths)
        self._kept: list[re.Pattern[str]] | None = None

    def _kept_patterns(self, scope: dict[str, Any]) -> list[re.Pattern[str]]:
        if self._kept is None:
            routes = getattr(scope.get("app"), "routes", None) or []
            self._kept = [
                compile_path(p)[0] for p in set(_route_paths(routes)) if p not in self._switched_paths
            ]
        return self._kept

    def hides(self, path: str, scope: dict[str, Any]) -> bool:
        candidates = {path, path.rstrip("/") or "/"}
        for cand in candidates:
            if any(rx.match(cand) for rx in self._switched):
                return not any(rx.match(cand) for rx in self._kept_patterns(scope) for cand in candidates)
        return False

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") == "http" and not config.console_w8_enabled() and self.hides(scope.get("path", ""), scope):
            scope = dict(scope)
            scope["path"] = UNKNOWN_PATH
            scope["raw_path"] = UNKNOWN_PATH.encode("ascii")
        await self.app(scope, receive, send)
