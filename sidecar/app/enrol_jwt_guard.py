"""S-2 Option A: enrol listener (8001) vs TLS full-pilot listener (8002).

Strict is the default (W1-E): on 8001 only enrol, health and the desired-state
bootstrap pair (GET desired-state, POST ack) pass; every other request is 403 with or
without a Bearer, except device IDs on the operator-set valve list. Valve IDs are explicit
(env); a stolen JWT cannot open the valve by itself (P2 from the S-2 decision record).
``PILOT_HTTP_STRICT=0`` is the observe-only break-glass: counters, never 403.
"""

from __future__ import annotations

import base64
import json
import logging

from prometheus_client import Counter

from . import config

logger = logging.getLogger(__name__)

_FORBIDDEN = json.dumps({"detail": "device JWT not accepted on HTTP enrol listener"}).encode()

swg_pilot_device_jwt_requests_total = Counter(
    "swg_pilot_device_jwt_requests_total",
    "Pilot requests that presented Authorization Bearer (device JWT candidate)",
    ["listener", "path"],
)
swg_pilot_enrol_safety_valve_opens_total = Counter(
    "swg_pilot_enrol_safety_valve_opens_total",
    "Post-strict safety valve openings for stranded endpoints (operator list only in this slice)",
)

_METRIC_PREFIXES = (
    "/pilot/enroll",
    "/pilot/heartbeat",
    "/pilot/refresh",
    "/pilot/status",
    "/pilot/desired-state",
    "/pilot/dlp",
    "/pilot/software",
    "/pilot/packages",
    "/pilot/activity",  # W7 AS-2: endpoint activity ingest (TLS listener only)
    "/health",
)

_ALWAYS_ON_8001 = frozenset({"/pilot/enroll", "/health"})
# Bootstrap: the agent learns control_plane_url (https://DATA:8443) here right after enrolment
# (pilot-connector reconcile.go:113,132). desired_state.py serves a bootstrap view on 8001.
_BOOTSTRAP_8001 = frozenset({("GET", "/pilot/desired-state"), ("POST", "/pilot/desired-state/ack")})


def _listener_label(port: int | None) -> str:
    if port in (config.SIDECAR_DATA_PLANE_PORT, config.SIDECAR_PILOT_TLS_PORT) and port:
        return str(port)
    return "other"


def _metric_path(path: str) -> str:
    for prefix in _METRIC_PREFIXES:
        if path == prefix or path.startswith(prefix + "/"):
            return prefix
    if path.startswith("/pilot/"):
        return "/pilot/other"
    return "other"


def _bearer(headers) -> str:
    for key, value in headers or ():
        if key.lower() == b"authorization":
            raw = value.decode("latin1", "ignore")
            if raw.lower().startswith("bearer "):
                return raw.split(" ", 1)[1].strip()
    return ""


def _unverified_device_id(token: str) -> str:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return ""
        payload = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
        return str(data.get("device_id") or data.get("sub") or "").strip()
    except Exception:
        return ""


def enrol_http_always_allowed(path: str) -> bool:
    return path in _ALWAYS_ON_8001


def strict_8001_allowed(method: str, path: str) -> bool:
    """True when strict 8001 serves (method, path): enrol, health or the bootstrap pair."""
    return enrol_http_always_allowed(path) or ((method or "").upper(), path) in _BOOTSTRAP_8001


def valve_open(token: str) -> bool:
    device_id = _unverified_device_id(token) if token else ""
    return bool(device_id) and device_id in config.PILOT_HTTP_VALVE_DEVICES


class EnrolJwtGuard:
    """ASGI middleware: JWT counters on 8001/8002; strict 403 on 8001 unless break-glass is set."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "websocket":
            # No WebSocket is on the strict 8001 allowlist (review P3-3): close before accept,
            # which the server answers with 403. Valve devices pass as for HTTP.
            server = scope.get("server") or (None, None)
            if (
                config.PILOT_HTTP_STRICT
                and config.SIDECAR_DATA_PLANE_PORT
                and server[1] == config.SIDECAR_DATA_PLANE_PORT
                and not valve_open(_bearer(scope.get("headers") or []))
            ):
                logger.info("enrol-jwt guard: websocket refused %s (strict 8001)", scope.get("path"))
                await send({"type": "websocket.close", "code": 1008})
                return
            await self.app(scope, receive, send)
            return
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        server = scope.get("server") or (None, None)
        port = server[1]
        data_ports = {p for p in (config.SIDECAR_DATA_PLANE_PORT, config.SIDECAR_PILOT_TLS_PORT) if p}
        if port not in data_ports:
            await self.app(scope, receive, send)
            return
        path = scope.get("path") or ""
        token = _bearer(scope.get("headers") or [])
        if token and path.startswith("/pilot/"):
            swg_pilot_device_jwt_requests_total.labels(
                listener=_listener_label(port), path=_metric_path(path)
            ).inc()
        if (
            config.PILOT_HTTP_STRICT
            and port == config.SIDECAR_DATA_PLANE_PORT
            and not strict_8001_allowed(scope.get("method") or "", path)
        ):
            if valve_open(token):
                await self.app(scope, receive, send)
                return
            logger.info("enrol-jwt guard: 403 %s %s (strict 8001)", scope.get("method"), path)
            await send(
                {
                    "type": "http.response.start",
                    "status": 403,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await send({"type": "http.response.body", "body": _FORBIDDEN})
            return
        await self.app(scope, receive, send)
