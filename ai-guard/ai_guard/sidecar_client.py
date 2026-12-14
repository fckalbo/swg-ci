"""The guard's only HTTP client: the sidecar's /internal/ai-guard/* routes.

Standard library only (urllib), called from background threads, never from the request path.
No proxy from the environment, no redirects, 3 s timeout. Never logs a payload or the token.
"""
from __future__ import annotations

import http.client
import json
import os
import urllib.error
import urllib.request

DEFAULT_URL = "http://sidecar-a:8000"
TIMEOUT_S = 3.0
_MAX_ANSWER = 4 * 1024 * 1024


class SidecarError(Exception):
    """The call did not succeed. kind is an error class name, safe to log."""

    def __init__(self, kind: str, status: int | None = None):
        super().__init__(kind)
        self.kind = kind
        self.status = status


class SidecarRejected(SidecarError):
    """HTTP 4xx: the sidecar refused this payload. Retrying the same payload will not help."""


class SidecarUnavailable(SidecarError):
    """HTTP 5xx, 3xx, a network error or an unreadable answer. Worth retrying later."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class SidecarClient:
    def __init__(self, base_url: str | None = None, token: str | None = None, timeout: float = TIMEOUT_S):
        url = base_url if base_url is not None else os.environ.get("AI_GUARD_SIDECAR_URL") or DEFAULT_URL
        self.base_url = url.rstrip("/")
        self._token = (token if token is not None else os.environ.get("AI_GUARD_INTERNAL_TOKEN") or "").strip()
        self.timeout = timeout
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def __repr__(self) -> str:          # never shows the token
        return f"SidecarClient({self.base_url!r})"

    def get_json(self, path: str):
        return self._call("GET", path, None)

    def post_json(self, path: str, payload):
        return self._call("POST", path, json.dumps(payload, separators=(",", ":")).encode("utf-8"))

    def _call(self, method: str, path: str, data: bytes | None):
        req = urllib.request.Request(self.base_url + path, data=data, method=method)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if self._token:
            req.add_header("X-SWG-Internal-Token", self._token)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read(_MAX_ANSWER + 1)
        except urllib.error.HTTPError as exc:
            exc.close()
            if 400 <= exc.code < 500:
                raise SidecarRejected(f"http_{exc.code}", exc.code) from None
            raise SidecarUnavailable(f"http_{exc.code}", exc.code) from None
        except (OSError, ValueError, http.client.HTTPException) as exc:   # URLError, timeouts, refused, bad URL
            raise SidecarUnavailable(type(exc).__name__) from None
        if len(raw) > _MAX_ANSWER:
            raise SidecarUnavailable("answer_too_large")
        try:
            return json.loads(raw) if raw else None
        except ValueError:
            raise SidecarUnavailable("bad_json") from None
