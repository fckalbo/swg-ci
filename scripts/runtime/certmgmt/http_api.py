"""Loopback HTTP handlers for Certificate Management (sidecar-facing)."""

from __future__ import annotations

import hmac
import json
import logging
import os
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from . import ca_lifecycle, ca_store, events, params as cert_params
from .admin_ui import admin_ui_status_dict, run_admin_ui_leaf_rotation
from .envoy_public import envoy_directory_report
from .locks import ROTATE_LOCK

LOG = logging.getLogger("certmgmt.http_api")

# Prometheus scrapes /metrics and docker healthchecks /healthz; either may
# close before wfile.write. That must not traceback while the tick thread runs.
_CLIENT_GONE = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)

# Every mutating call (leaf/CA rotate, Admin UI cert+key import) and the state reads
# (status: event history + Admin UI cert state; staged CA) need this token (F-003).
# Fail closed: no strong token configured => those calls are refused with 503.
# /healthz, /metrics and the public CA (/v1/certs/ca.pem) stay open.
API_TOKEN_ENV = "CERT_ROTATOR_API_TOKEN"
TOKEN_HEADER = "X-Amastan-Cert-Token"
_MIN_TOKEN_LEN = 32
_TOKEN_GATED_GETS = frozenset(
    {"/v1/certs/status", "/v1/certs/ca/staged.pem", "/v1/certs/ca/staged-interception.pem"}
)


def configured_api_token() -> str | None:
    token = (os.environ.get(API_TOKEN_ENV) or "").strip()
    if len(token) < _MIN_TOKEN_LEN or token.startswith("__"):
        return None
    return token


def _presented_token(headers) -> str:
    direct = (headers.get(TOKEN_HEADER) or "").strip()
    if direct:
        return direct
    auth = (headers.get("Authorization") or "").strip()
    if auth[:7].lower() == "bearer ":
        return auth[7:].strip()
    return ""


def build_handler(
    *,
    cfg: dict[str, Any],
    request_leaf_rotate: Callable[[dict[str, Any] | None], bool],
    heartbeat_ok: Callable[[], bool],
    rotate_lock=None,
    request_admin_ui_import: Callable[[str, str], dict[str, Any]] | None = None,
) -> type[BaseHTTPRequestHandler]:
    ca_cert: Path = cfg["ca_cert"]
    leaf_cert: Path = cfg["target_cert"]
    ca_key: Path = cfg["ca_key"]
    events_file = Path(os.environ.get("CERT_EVENTS_FILE", str(ca_cert.parent / ".rotate" / "events.json")))
    lock = rotate_lock if rotate_lock is not None else ROTATE_LOCK

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
            LOG.debug(fmt, *args)

        def _write_body(
            self,
            code: int,
            data: bytes,
            content_type: str,
            extra_headers: list[tuple[str, str]] | None = None,
        ) -> None:
            try:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                if extra_headers:
                    for key, value in extra_headers:
                        self.send_header(key, value)
                self.end_headers()
                self.wfile.write(data)
            except _CLIENT_GONE:
                LOG.debug("client disconnected writing %s", getattr(self, "path", "?"))

        def _json(self, code: int, body: dict | list | str) -> None:
            data = body if isinstance(body, (bytes, bytearray)) else json.dumps(body).encode("utf-8")
            self._write_body(code, data, "application/json")

        def _pem(self, code: int, pem: str, *, filename: str = "amastan-ca.crt") -> None:
            data = pem.encode("utf-8")
            self._write_body(
                code,
                data,
                "application/x-pem-file",
                extra_headers=[("Content-Disposition", f'attachment; filename="{filename}"')],
            )

        def _plain(self, code: int, body: bytes) -> None:
            self._write_body(code, body, "text/plain; charset=utf-8")

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            if not raw or not raw.strip():
                return {}
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError as e:
                raise cert_params.ParamError(f"invalid JSON body: {e}") from e
            if parsed is None:
                return {}
            if not isinstance(parsed, dict):
                raise cert_params.ParamError("body must be a JSON object")
            return parsed

        def do_GET(self) -> None:
            try:
                self._do_GET()
            except _CLIENT_GONE:
                LOG.debug("client disconnected during GET %s", self.path)

        def _authorized(self) -> bool:
            expected = configured_api_token()
            if expected is None:
                LOG.error("refusing %s %s: %s is not configured", self.command, self.path, API_TOKEN_ENV)
                self._json(503, {"error": f"{API_TOKEN_ENV} not configured; API disabled"})
                return False
            presented = _presented_token(self.headers)
            if not presented or not hmac.compare_digest(
                presented.encode("utf-8"), expected.encode("utf-8")
            ):
                LOG.warning(
                    "refusing %s %s from %s: bad or missing token",
                    self.command,
                    self.path,
                    self.client_address[0],
                )
                self._json(401, {"error": "unauthorized"})
                return False
            return True

        def _do_GET(self) -> None:
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path in _TOKEN_GATED_GETS and not self._authorized():
                return
            if path in ("/healthz",):
                if not heartbeat_ok():
                    self._plain(503, b"stale\n")
                else:
                    self._plain(200, b"ok\n")
                return
            if path in ("/metrics",):
                from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

                data = generate_latest()
                self._write_body(200, data, CONTENT_TYPE_LATEST)
                return
            if path == "/v1/certs/status":
                status = ca_store.read_status(
                    ca_cert=ca_cert,
                    leaf_cert=leaf_cert,
                    warn_days=ca_store.leaf_warn_days(),
                )
                ca_rotation = ca_lifecycle.rotation_state(ca_cert)
                status["ca_rotation"] = ca_rotation
                if ca_rotation.get("status") == "pending_confirm":
                    timeout = ca_rotation.get("timeout_no_admin_action")
                    if timeout is not None:
                        status["timeout_no_admin_action"] = timeout
                status["events"] = events.read_events(events_file)
                # File names only (W2-PF2): the console judges "certs/envoy incomplete" from
                # this, because its sidecar has no mount of that folder.
                status["envoy_files"] = envoy_directory_report(ca_cert.parent)
                # W4-CA / Q9: interception vs appliance CA (never claim split when keys match).
                status["interception_ca"] = ca_lifecycle.interception_ca_status(ca_cert.parent)
                if cfg.get("admin_ui_scheme") == "https":
                    try:
                        status["admin_ui"] = admin_ui_status_dict(cfg)
                    except Exception as exc:
                        status["admin_ui"] = {"present": False, "error": str(exc)}
                self._json(200, status)
                return
            if path == "/v1/certs/ca.pem":
                try:
                    self._pem(200, ca_store.ca_pem_only(ca_cert))
                except Exception as e:
                    self._json(404, {"error": str(e)})
                return
            if path == "/v1/certs/ca/staged.pem":
                try:
                    self._pem(
                        200,
                        ca_lifecycle.staged_ca_pem(ca_cert),
                        filename="amastan-ca-staged.crt",
                    )
                except FileNotFoundError as e:
                    self._json(404, {"error": str(e)})
                except Exception as e:
                    self._json(500, {"error": str(e)})
                return
            if path == "/v1/certs/ca/staged-interception.pem":
                try:
                    self._pem(
                        200,
                        ca_lifecycle.staged_interception_ca_pem(ca_cert),
                        filename="amastan-interception-ca-staged.crt",
                    )
                except FileNotFoundError as e:
                    self._json(404, {"error": str(e)})
                except Exception as e:
                    self._json(500, {"error": str(e)})
                return
            self._plain(404, b"not found\n")

        def do_POST(self) -> None:
            try:
                self._do_POST()
            except _CLIENT_GONE:
                LOG.debug("client disconnected during POST %s", self.path)

        def _do_POST(self) -> None:
            path = urlparse(self.path).path.rstrip("/") or "/"
            if not self._authorized():
                return
            try:
                body = self._read_json_body()
                if path == "/v1/certs/admin-ui/import":
                    if request_admin_ui_import is None:
                        self._json(503, {"error": "admin UI import unavailable"})
                        return
                    cert_pem = str(body.get("cert_pem") or body.get("certificate_pem") or "")
                    key_pem = str(body.get("key_pem") or body.get("private_key_pem") or "")
                    if not cert_pem.strip() or not key_pem.strip():
                        raise cert_params.ParamError("cert_pem and key_pem are required")
                    with lock:
                        meta = request_admin_ui_import(cert_pem, key_pem)
                    self._json(200, {"status": "ok", "action": "admin_ui_import", "admin_ui": meta})
                    return
                if path == "/v1/certs/leaf/rotate":
                    leaf_opts = cert_params.validate_leaf_params(body)
                    with lock:
                        ok = request_leaf_rotate(leaf_opts or None)
                    if not ok:
                        self._json(
                            502,
                            {
                                "status": "error",
                                "action": "leaf_rotate",
                                "leaf_rotated": False,
                                "error": "leaf rotation failed (envoy health or promote)",
                                "params": leaf_opts or {},
                            },
                        )
                        return
                    self._json(
                        200,
                        {
                            "status": "ok",
                            "action": "leaf_rotate",
                            "leaf_rotated": True,
                            "params": leaf_opts or {},
                        },
                    )
                    return
                if path == "/v1/certs/ca/rotate/start":
                    with lock:
                        meta = ca_lifecycle.start_ca_rotation(
                            ca_cert=ca_cert, ca_key=ca_key, body=body
                        )
                    self._json(200, meta)
                    return
                if path == "/v1/certs/ca/rotate/abort":
                    with lock:
                        meta = ca_lifecycle.abort_ca_rotation(ca_cert=ca_cert, ca_key=ca_key)
                    self._json(200, meta)
                    return
                if path == "/v1/certs/ca/rotate/confirm":
                    with lock:
                        meta = ca_lifecycle.confirm_ca_rotation(ca_cert=ca_cert, ca_key=ca_key)
                        ca_activated = True
                        leaf_ok = False
                        leaf_error = None
                        try:
                            leaf_ok = bool(request_leaf_rotate(None))
                        except Exception as e:
                            leaf_error = str(e)
                            LOG.exception("leaf rotate after CA confirm failed")
                        meta["ca_activated"] = ca_activated
                        meta["leaf_rotated"] = leaf_ok
                        # W2-PF16 / proof attempt 5 finding 29: re-issue a ca-issued Admin UI
                        # leaf under the live CA (imported leaves are left alone). A failure
                        # here must not roll the CA back; the periodic check retries and the
                        # Certificates status reports the stale leaf.
                        if cfg.get("admin_ui_scheme") == "https":
                            try:
                                if not run_admin_ui_leaf_rotation(cfg, None):
                                    LOG.error(
                                        "Admin UI certificate could not be re-issued under the "
                                        "live CA after activation"
                                    )
                            except Exception:
                                LOG.exception(
                                    "Admin UI certificate re-issue after CA activation failed"
                                )
                        if not leaf_ok:
                            meta["status"] = "ca_activated_leaf_pending"
                            meta["message"] = (
                                "CA activated but leaf rotation failed; retry POST /v1/certs/leaf/rotate"
                            )
                            if leaf_error:
                                meta["leaf_error"] = leaf_error
                            self._json(502, meta)
                            return
                        if meta.get("old_key_removed") is False:
                            # W2-PF11 round 2: the CA is active, but its predecessor's key is
                            # still on the box: an error the console shows, not a log line.
                            meta["status"] = "activated_old_key_kept"
                            meta["message"] = str(meta.get("old_key_error") or "the old CA key was not removed")
                            self._json(502, meta)
                            return
                        meta["status"] = "activated"
                        meta["message"] = "New CA active and leaf rotated. Re-push agents."
                        self._json(200, meta)
                        return
            except ca_lifecycle.CaRotationConflict as e:
                self._json(409, {"error": str(e)})
                return
            except ca_lifecycle.CaActivationError as e:
                # W2-PF3: the CA was not activated (refused before, or put back after a failure);
                # the text is for the operator (no host path, no key material).
                LOG.error("CA activation refused: %s", e)
                self._json(409, {"error": str(e), "status": "not_activated", "ca_activated": False})
                return
            except cert_params.ParamError as e:
                self._json(400, {"error": str(e)})
                return
            except FileNotFoundError as e:
                self._json(404, {"error": str(e)})
                return
            except Exception as e:
                LOG.exception("cert API error")
                self._json(500, {"error": str(e)})
                return
            self._plain(404, b"not found\n")

    return Handler
