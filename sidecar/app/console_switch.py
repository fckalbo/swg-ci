"""W8 console switch (``SWG_CONSOLE_W8``, ``config.console_w8_enabled``), off by default.

- ``require_console_w8``: a router / route dependency on the routes that exist only for the W8 console
  (dashboard/routes.py, dashboard_trends.py, the single-alert read in notifications/routes.py). Off, they
  answer 404 ``{"detail": "Not Found"}`` exactly like an unknown path, before any role check.
- ``GET /api/user/console``: the state, for the Admin UI (any console role; no database read). Unknown
  or unreadable state is "off" in the UI (fail closed to the classic console).

Not switched (gate or honesty fixes, not W8 features): the scoped inbox and its personal routes, the
console gate on preferences, #322 and P4.

W8 slice 2 (plan §4.10, §4.11): the switch is a runtime setting, read at call time, so no restart.
- Redis key ``swg:console:w8`` holds JSON ``{"on": true|false, "by": ..., "at": ...}``. With no stored
  value the environment default applies (``config.console_w8_enabled``, shipped off everywhere).
- Fails closed to the old console: Redis unreadable (no client, outage, open breaker, any error) or a
  malformed value (``on`` not a real boolean) is off, whatever the environment says.
- ``GET`` / ``PUT /api/admin/console/switch``: superadmin, API tokens refused, ``console.switch`` in the
  admin trail (started before the write, so no change when the trail is down).
- Lite is frozen: on the Lite pack (``modules.registry_loader.current_pack``) the stored value is
  ignored and the PUT answers 409. Community runs the ``lite`` layout with ``SWG_PACK=community``.
- Off hides the W8 routes again at once; saved layouts stay in Mongo and come back when it is on.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any, Iterable

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, StrictBool
from starlette.routing import compile_path

from . import config, database
from .admin_audit_chain import guarded_admin_change
from .api_tokens import require_interactive_session
from .auth import Identity
from .modules.registry_loader import current_pack
from .rbac import require_role
from .redis_call import redis_call

logger = logging.getLogger(__name__)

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


# The runtime setting (W8 slice 2). Shared by every control sidecar of the box (HA: sidecar-a and -b).
SWITCH_KEY = "swg:console:w8"
AUDIT_ACTION = "console.switch"


def _is_lite() -> bool:
    """The frozen Lite pack, by the sidecar's own rule (SWG_PACK, else the lite layout). Community runs
    the lite layout too, with SWG_PACK=community, and keeps the switch."""
    return current_pack() == "lite"


async def _get_stored() -> Any:
    """The raw stored value, or None when nothing is stored. Raises when Redis cannot be read."""
    client = database.redis_client
    if client is None:
        raise RuntimeError("Redis client not initialized")
    return await redis_call(client.get, SWITCH_KEY)


# A PUT-written value is about 100 bytes. Anything over this is malformed (review w8-s12 P2): a padded
# but valid document must not turn the console on or cost a decode and json.loads on every request.
MAX_STORED_BYTES = 4096


def _stored_size(raw: Any) -> int | None:
    """Byte length of the stored value, counted before any decode; None for an unknown type."""
    if isinstance(raw, memoryview):
        # nbytes, not len(): a view cast to wider items (``.cast("I")``) has fewer items than bytes.
        return raw.nbytes
    if isinstance(raw, (bytes, bytearray)):
        return len(raw)
    if isinstance(raw, str):
        # UTF-8 uses at most 4 bytes per character: only a short string needs the exact count.
        if len(raw) > MAX_STORED_BYTES:
            return len(raw)
        return len(raw.encode("utf-8", "surrogatepass"))
    return None


def _parse_stored(raw: Any) -> bool | None:
    """``on`` of a stored ``{"on": <bool>, ...}``; None when the value is malformed or over 4 KiB."""
    size = _stored_size(raw)
    if size is None or size > MAX_STORED_BYTES:
        return None
    try:
        text = bytes(raw).decode("utf-8") if isinstance(raw, (bytes, bytearray, memoryview)) else raw
        doc = json.loads(text) if isinstance(text, str) else None
    except (UnicodeDecodeError, ValueError):
        return None
    if isinstance(doc, dict) and isinstance(doc.get("on"), bool):
        return doc["on"]
    return None


async def console_w8_state() -> dict[str, Any]:
    """``{"on", "source", "available"}``; source is default | stored | malformed | unreadable | lite."""
    if _is_lite():
        return {"on": False, "source": "lite", "available": False}
    try:
        raw = await _get_stored()
    except Exception:  # noqa: BLE001 - any read failure fails closed to the old console
        logger.warning("console switch: %s unreadable; the old console is served", SWITCH_KEY, exc_info=True)
        return {"on": False, "source": "unreadable", "available": True}
    if raw is None:
        return {"on": config.console_w8_enabled(), "source": "default", "available": True}
    on = _parse_stored(raw)
    if on is None:
        logger.warning("console switch: %s is malformed; the old console is served", SWITCH_KEY)
        return {"on": False, "source": "malformed", "available": True}
    return {"on": on, "source": "stored", "available": True}


async def console_w8_on() -> bool:
    """True only when the W8 console is served right now (see ``console_w8_state``)."""
    return (await console_w8_state())["on"] is True


async def require_console_w8() -> None:
    """404 as if absent while the W8 console is off."""
    if not await console_w8_on():
        raise HTTPException(status_code=404, detail="Not Found")


@router.get("/api/user/console")
async def console_state(principal: Identity = Depends(require_role("console"))) -> dict[str, bool]:
    """Whether this appliance serves the W8 console right now. Read-only."""
    _ = principal
    return {"w8": await console_w8_on()}


class ConsoleSwitchBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    on: StrictBool


@router.get("/api/admin/console/switch")
async def console_switch_read(principal: Identity = Depends(require_role("superadmin"))) -> dict[str, Any]:
    """The switch state and where it comes from (superadmin, interactive session only)."""
    require_interactive_session(principal)
    return await console_w8_state()


@router.put("/api/admin/console/switch")
async def console_switch_write(
    body: ConsoleSwitchBody,
    request: Request,
    principal: Identity = Depends(require_role("superadmin")),
) -> dict[str, Any]:
    """Turn the W8 console on or off for the whole box, without a restart. Audited as console.switch."""
    require_interactive_session(principal)
    if _is_lite():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "console_switch_not_on_lite", "message": "The new console is not available on Lite."},
        )
    before = await console_w8_state()
    value = json.dumps(
        {"on": body.on, "by": principal.user_id, "at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")},
        separators=(",", ":"),
    )

    async def perform() -> dict[str, Any]:
        client = database.redis_client
        try:
            if client is None:
                raise RuntimeError("Redis client not initialized")
            await redis_call(client.set, SWITCH_KEY, value)
        except Exception as exc:  # noqa: BLE001 - nothing was stored: say so, do not look successful
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="The console setting could not be stored; nothing was changed.",
            ) from exc
        return await console_w8_state()

    return await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        action=AUDIT_ACTION,
        started_details={"to": "on" if body.on else "off", "from": "on" if before["on"] else "off",
                         "source_before": before["source"]},
        perform=perform,
        completed_details=lambda r: {"source_after": r.get("source")},
    )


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
        # The path test first: only W8-only paths read the runtime setting (one Redis read each).
        if scope.get("type") == "http" and self.hides(scope.get("path", ""), scope) and not await console_w8_on():
            scope = dict(scope)
            scope["path"] = UNKNOWN_PATH
            scope["raw_path"] = UNKNOWN_PATH.encode("ascii")
        await self.app(scope, receive, send)
