"""ASGI lane tagging: unix (Caddy → operator) vs tcp (hop :8088)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from starlette.types import ASGIApp, Receive, Scope, Send

LaneKind = Literal["unix", "tcp"]

LANE_SCOPE_KEY = "goblin.lane"


@dataclass
class ProxyLaneStatus:
    ok: bool = True
    message: str = ""


class LaneMiddleware:
    """Wrap the FastAPI app so each listener sets scope[LANE_SCOPE_KEY]."""

    def __init__(self, app: ASGIApp, lane: LaneKind) -> None:
        self.app = app
        self.lane = lane

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] in {"http", "websocket"}:
            scope = dict(scope)
            scope[LANE_SCOPE_KEY] = self.lane
        await self.app(scope, receive, send)


def lane_from_scope(scope: dict[str, Any]) -> LaneKind:
    raw = scope.get(LANE_SCOPE_KEY)
    return "unix" if raw == "unix" else "tcp"


def is_proxy_lane(scope: dict[str, Any]) -> bool:
    return lane_from_scope(scope) == "unix"