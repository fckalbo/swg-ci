"""Data-plane path allowlist (plan S1 / P1-05).

sidecar-a listens on the management/loopback port (8000, full API) and data-plane ports
(8001 HTTP enrol, 8002 TLS full-pilot via HAProxy :8443). On those data ports only the
Windows agent surface is served; everything else (admin API, login, /docs, /openapi.json) is a 404.
On the TLS port only, the exact staff browser paths of C-1 are served too (block-page appeal and
remote-browser launch); the enrolment port never serves them.

The port comes from the ASGI ``scope["server"]`` (the local socket), never from Host or
X-Forwarded-* headers, so a data-LAN client cannot talk its way past it.
"""

from __future__ import annotations

import json
import logging
import re

from . import config

logger = logging.getLogger(__name__)

_NOT_FOUND = json.dumps({"detail": "Not Found"}).encode()
_RBI_LAUNCH_PAGE_RE = re.compile(config.DATA_PLANE_RBI_LAUNCH_PAGE_PATTERN)
_RBI_LAUNCH_STATUS_RE = re.compile(config.DATA_PLANE_RBI_LAUNCH_STATUS_PATTERN)


def _tls_browser_path(method: str, path: str) -> bool:
    """C-1: the exact staff browser paths (appeal POST, button POST, Preparing page and poll GETs)."""
    if (method, path) in config.DATA_PLANE_TLS_BROWSER_EXACT:
        return True
    return method == "GET" and bool(_RBI_LAUNCH_PAGE_RE.fullmatch(path) or _RBI_LAUNCH_STATUS_RE.fullmatch(path))


def data_plane_path_allowed(method: str, path: str, port: int | None = None) -> bool:
    """True when (method, path) may be served on data-plane listener ``port``.

    The Windows agent surface is served on both data ports. The staff browser paths (C-1) are
    served on the data TLS listener (``SIDECAR_PILOT_TLS_PORT``, HAProxy :8443) only: never on the
    enrolment listener, nor when the port is not known (W3-R1 r4 ruling f). No OPTIONS anywhere.
    """
    method = (method or "").upper()
    path = path or ""
    if path in config.DATA_PLANE_ALLOWED_PATHS:
        return True
    if any(path.startswith(prefix) for prefix in config.DATA_PLANE_ALLOWED_PREFIXES):
        return True
    if (method, path) in config.DATA_PLANE_ALLOWED_EXACT:
        return True
    tls_port = config.SIDECAR_PILOT_TLS_PORT
    return bool(tls_port) and port == tls_port and _tls_browser_path(method, path)


class DataPlaneGuard:
    """Pure ASGI middleware; outermost so nothing else runs for a refused path."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http":
            server = scope.get("server") or (None, None)
            data_ports = {p for p in (config.SIDECAR_DATA_PLANE_PORT, config.SIDECAR_PILOT_TLS_PORT) if p}
            if server[1] in data_ports and not data_plane_path_allowed(
                scope.get("method", "GET"), scope.get("path", ""), server[1]
            ):
                logger.info("data-plane guard: 404 %s %s", scope.get("method"), scope.get("path"))
                await send(
                    {
                        "type": "http.response.start",
                        "status": 404,
                        "headers": [(b"content-type", b"application/json")],
                    }
                )
                await send({"type": "http.response.body", "body": _NOT_FOUND})
                return
        await self.app(scope, receive, send)
