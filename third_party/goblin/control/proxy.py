"""Caddy front-proxy routing. Control owns the route table."""

from __future__ import annotations

import logging
import os
import ssl
import subprocess
import time
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from string import Template
from collections.abc import Callable
from typing import Any, Protocol

from . import db as db_mod
from .shared_volume_file import apply_shared_volume_file_metadata

logger = logging.getLogger(__name__)

DEFAULT_PROXY_CONTAINER = "goblin-proxy"
DEFAULT_PROXY_NETWORK = "goblin-proxy"
DEFAULT_PROXY_IP = "172.30.0.2"

# Paths **inside** the Caddy container (must match g0-enable-proxy.sh volume mounts).
CONTAINER_CADDYFILE = "/etc/caddy/Caddyfile"
CONTAINER_ROUTES_DIR = "/etc/caddy/routes"
CONTAINER_ROUTES_FILE = f"{CONTAINER_ROUTES_DIR}/goblin-sessions.caddy"
APPLIANCE_ROUTES_DIR = "/etc/goblin-routes"
APPLIANCE_ROUTES_FILE = f"{APPLIANCE_ROUTES_DIR}/goblin-sessions.caddy"
CONTAINER_ADMIN_SOCKET = "/run/goblin/caddy-admin.sock"
CONTAINER_CONTROL_SOCKET = "/run/goblin/control.sock"
CONTAINER_TLS_CERT = "/etc/goblin/tls.crt"
CONTAINER_TLS_KEY = "/etc/goblin/tls.key"

CONTROL_UPSTREAM_UNIX = f"unix//{CONTAINER_CONTROL_SOCKET}"


class ProxyRouteError(RuntimeError):
    def __init__(self, message: str, *, stderr: str = "") -> None:
        super().__init__(message)
        self.stderr = stderr


@dataclass(frozen=True)
class ProxySyncResult:
    ok: bool
    stderr: str = ""


class RouteManager(Protocol):
    def upsert_session(self, session_id: str, upstream: str) -> None: ...

    def remove_session(self, session_id: str) -> None: ...

    def sync(self) -> ProxySyncResult: ...


def caddy_admin_unix_address(socket_path: str) -> str:
    """Network address for `caddy reload --address` (not the Caddyfile `admin` directive)."""
    raw = (socket_path or "").strip()
    if raw.startswith("unix//"):
        return raw
    if raw.startswith("unix:///"):
        return f"unix//{raw.removeprefix('unix:///')}"
    if raw.startswith("unix://"):
        rest = raw.removeprefix("unix://")
        return f"unix//{rest.lstrip('/')}"
    if raw.startswith("/"):
        return f"unix//{raw.lstrip('/')}"
    return f"unix//{raw}"


def build_caddy_reload_argv(
    *,
    caddy_executable_prefix: list[str],
    config_path: str,
    admin_socket: str,
) -> list[str]:
    return [
        *caddy_executable_prefix,
        "reload",
        "--config",
        config_path,
        "--address",
        caddy_admin_unix_address(admin_socket),
    ]


@dataclass
class RouteTable:
    """In-memory route table mirrored to Caddy when a client is attached."""

    bind_host: str
    https_port: int
    control_upstream: str = CONTROL_UPSTREAM_UNIX
    forward_auth_upstream: str | None = None
    routes: dict[str, str] = field(default_factory=dict)
    _lock: threading.RLock = field(default_factory=threading.RLock)
    _client: RouteManager | None = None
    _last_error: ProxyRouteError | None = None
    _pending_reload: bool = False

    @property
    def last_proxy_error(self) -> ProxyRouteError | None:
        return self._last_error

    def attach(self, client: RouteManager) -> None:
        self._client = client

    def caddy_upstream_for(self, session_id: str) -> str:
        with self._lock:
            return self.routes.get(session_id) or f"goblin-{session_id}:8080"

    def mark_pending_reload(self) -> None:
        self._pending_reload = True

    @property
    def pending_reload(self) -> bool:
        return self._pending_reload

    def reconcile(self, routes: dict[str, str]) -> None:
        with self._lock:
            self._apply_and_sync_locked(routes)

    def sync_from_database(self, database: db_mod.Database) -> None:
        with self._lock:
            mapping = proxy_routes_from_db(database, upstream_for=self.caddy_upstream_for)
            logger.debug(
                "proxy route sync session_ids=%s",
                sorted(mapping.keys()),
            )
            self._apply_and_sync_locked(mapping)

    def _apply_and_sync_locked(self, routes: dict[str, str]) -> None:
        self.routes = dict(routes)
        if not self._client:
            self._pending_reload = False
            return
        result = self._client.sync()
        if not result.ok:
            self._pending_reload = True
            self._last_error = ProxyRouteError("caddy reload failed", stderr=result.stderr)
            raise self._last_error
        self._pending_reload = False
        self._last_error = None

    def upsert_session(self, session_id: str, upstream: str | None = None) -> None:
        up = upstream or self.caddy_upstream_for(session_id)
        merged = self.snapshot()
        merged[session_id] = up
        self.reconcile(merged)

    def remove_session(self, session_id: str) -> None:
        merged = self.snapshot()
        merged.pop(session_id, None)
        try:
            self.reconcile(merged)
        except ProxyRouteError:
            logger.error("caddy reload after remove failed", exc_info=False)

    def session_upstream(self, session_id: str) -> str:
        return self.caddy_upstream_for(session_id)

    def snapshot(self) -> dict[str, str]:
        with self._lock:
            return dict(self.routes)


def proxy_routes_from_db(
    database: db_mod.Database,
    *,
    upstream_for: Callable[[str], str] | None = None,
) -> dict[str, str]:
    pick = upstream_for or (lambda sid: f"goblin-{sid}:8080")
    out: dict[str, str] = {}
    for row in db_mod.list_sessions(database):
        if row.get("status") == "running":
            sid = str(row["id"])
            out[sid] = pick(sid)
    return out


def sync_proxy_routes(
    database: db_mod.Database,
    table: RouteTable,
    *,
    log_errors: bool = True,
) -> bool:
    try:
        table.sync_from_database(database)
        return True
    except ProxyRouteError as exc:
        if log_errors:
            logger.error("proxy route sync failed: %s", exc.stderr or exc)
        table.mark_pending_reload()
        return False


def proxy_route_public_host_header(settings: Any) -> str | None:
    """Host header (and SNI) for appliance probes via GOBLIN_HOP_PROXY_IP (hop network)."""
    if not (
        getattr(settings, "goblin_appliance", False)
        and getattr(settings, "goblin_proxy_enabled", False)
        and str(getattr(settings, "goblin_proxy_ip", "") or "").strip()
    ):
        return None
    port = int(settings.public_https_port)
    host = str(settings.public_bind_ip).strip()
    port_s = "" if port == 443 else f":{port}"
    return f"{host}{port_s}"


def proxy_route_probe_url(settings: Any, session_id: str) -> str:
    """HTTPS URL used to confirm the session route is live on the front proxy."""
    if (
        getattr(settings, "goblin_appliance", False)
        and getattr(settings, "goblin_proxy_enabled", False)
    ):
        hop_proxy = str(getattr(settings, "goblin_hop_proxy_ip", "") or "").strip()
        if hop_proxy:
            port = int(settings.public_https_port)
            port_s = "" if port == 443 else f":{port}"
            return f"https://{hop_proxy}{port_s}/s/{session_id}/"
        proxy_ip = str(getattr(settings, "goblin_proxy_ip", "") or "").strip()
        if proxy_ip:
            port = int(settings.public_https_port)
            port_s = "" if port == 443 else f":{port}"
            return f"https://{proxy_ip}{port_s}/s/{session_id}/"
    return settings.connect_url_for(session_id)


def probe_session_route_status(settings: Any, session_id: str) -> tuple[int | None, str | None]:
    """One GET to the session path; returns (status_code, transport_error)."""
    import httpx

    url = proxy_route_probe_url(settings, session_id)
    tls_ca = getattr(settings, "goblin_tls_ca", None)
    verify: bool | str | ssl.SSLContext = True
    headers: dict[str, str] = {}
    extensions: dict[str, str] = {}
    host_header = proxy_route_public_host_header(settings)
    if host_header:
        headers["Host"] = host_header
        extensions["sni_hostname"] = str(settings.public_bind_ip).strip()
    if tls_ca:
        import ssl

        verify = ssl.create_default_context(cafile=str(tls_ca))
    try:
        with httpx.Client(verify=verify, timeout=2.0, follow_redirects=False) as client:
            req_kw: dict[str, Any] = {}
            if headers:
                req_kw["headers"] = headers
            if extensions:
                req_kw["extensions"] = extensions
            response = client.get(url, **req_kw)
        return response.status_code, None
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"


def confirm_running_session_routes(
    settings: Any,
    database: db_mod.Database,
    *,
    timeout: float = 10.0,
) -> tuple[bool, str]:
    """Return (ok, reason). Live means gate 401 on each running session path."""
    deadline = time.monotonic() + float(timeout)
    last_failures: list[str] = []
    while time.monotonic() < deadline:
        running = [
            str(row["id"])
            for row in db_mod.list_sessions(database)
            if row.get("status") == "running"
        ]
        if not running:
            return True, ""
        last_failures = []
        pending = False
        for sid in running:
            code, err = probe_session_route_status(settings, sid)
            if code == 401:
                continue
            pending = True
            bit = f"{sid} status={code}" if code is not None else f"{sid} transport={err}"
            last_failures.append(bit)
        if not pending:
            return True, ""
        time.sleep(0.2)
    detail = "; ".join(last_failures) or "unknown"
    logger.warning(
        "running session route confirm gave up failures=%s",
        detail,
    )
    via = "proxy" if proxy_route_public_host_header(settings) else "public"
    reason = f"probe timeout to {via}: {detail}"
    return False, reason


def confirm_session_route_live(
    settings: Any,
    session_id: str,
    *,
    timeout: float = 10.0,
) -> bool:
    """Return True when the front proxy serves the session path with gate 401 (route live)."""
    import httpx

    url = proxy_route_probe_url(settings, session_id)
    deadline = time.monotonic() + float(timeout)
    last_status: int | None = None
    last_exc: str | None = None
    while time.monotonic() < deadline:
        last_status, last_exc = probe_session_route_status(settings, session_id)
        if last_status == 401:
            return True
        time.sleep(0.2)
    logger.warning(
        "session route probe gave up url=%s last_status=%s last_error=%s",
        url,
        last_status,
        last_exc,
    )
    return False


class RecordingRouteManager:
    """Test double that records sync calls."""

    def __init__(self, table: RouteTable) -> None:
        self.table = table
        self.sync_count = 0

    def upsert_session(self, session_id: str, upstream: str) -> None:
        if upstream:
            self.table.routes[session_id] = upstream

    def remove_session(self, session_id: str) -> None:
        self.table.routes.pop(session_id, None)

    def sync(self) -> ProxySyncResult:
        self.sync_count += 1
        return ProxySyncResult(ok=True)


def _forward_auth_upstream(table: RouteTable) -> str:
    return table.forward_auth_upstream or table.control_upstream


def _session_handle_lines(sid: str, upstream: str, ctl: str, *, auth_upstream: str) -> list[str]:
    return [
        "  @has_ticket query t=*",
        "  handle @has_ticket {",
        f"    rewrite * /internal/v1/proxy/auth?s={sid}&t={{http.request.uri.query.t}}",
        f"    reverse_proxy {ctl}",
        "  }",
        "  handle {",
        f"    forward_auth {auth_upstream} {{",
        f"      uri /internal/v1/proxy/verify?s={sid}",
        "      copy_headers Cookie Set-Cookie",
        "      header_up -Connection",
        "      header_up -Upgrade",
        "      header_up -Sec-WebSocket-Key",
        "      header_up -Sec-WebSocket-Version",
        "      header_up -Sec-WebSocket-Extensions",
        "      header_up -Sec-WebSocket-Protocol",
        "      transport http {",
        "        versions 1.1",
        "      }",
        "    }",
        "    reverse_proxy {",
        f"      to {upstream}",
        "      flush_interval -1",
        "      header_up -X-Goblin-*",
        "      transport http {",
        "        versions 1.1 2",
        "      }",
        "    }",
        "  }",
    ]


def render_session_routes(table: RouteTable) -> str:
    ctl = table.control_upstream
    auth_ctl = _forward_auth_upstream(table)
    """Caddy snippet: use `handle` (not handle_path) so /s/<id>/ reaches Neko with path_prefix set."""
    lines: list[str] = []
    for sid in sorted(table.routes.keys()):
        upstream = table.routes[sid]
        lines.append(f"handle /s/{sid} {{")
        lines.append(f"  redir /s/{sid}/ permanent")
        lines.append("}")
        for path in (f"/s/{sid}/", f"/s/{sid}/*"):
            lines.append(f"handle {path} {{")
            lines.extend(_session_handle_lines(sid, upstream, ctl, auth_upstream=auth_ctl))
            lines.append("}")
        lines.append("")
    return "\n".join(lines).strip() + ("\n" if lines else "")


def atomic_write_routes(host_dir: Path, text: str, *, filename: str = "goblin-sessions.caddy") -> None:
    """Write routes atomically: bind-mount the directory, not a single file inode."""
    host_dir.mkdir(parents=True, exist_ok=True)
    target = host_dir / filename
    fd, tmp_name = tempfile.mkstemp(prefix=".goblin-routes-", suffix=".tmp", dir=host_dir)
    try:
        apply_shared_volume_file_metadata(fd, host_dir)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _default_fmt_routes(host_routes_file: Path) -> ProxySyncResult:
    try:
        proc = subprocess.run(
            [
                "docker",
                "exec",
                DEFAULT_PROXY_CONTAINER,
                "caddy",
                "fmt",
                "--overwrite",
                CONTAINER_ROUTES_FILE,
            ],
            capture_output=True,
            timeout=30,
            text=True,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return ProxySyncResult(ok=False, stderr=str(exc))
    err = (proc.stderr or proc.stdout or "").strip()
    if proc.returncode != 0:
        return ProxySyncResult(ok=False, stderr=err)
    return ProxySyncResult(ok=True)


class FileRouteManager:
    """Writes session routes and reloads Caddy; failures surface to create_session."""

    def __init__(
        self,
        table: RouteTable,
        *,
        routes_dir: Path,
        validate_fn: Callable[[], ProxySyncResult] | None = None,
        reload_fn: Callable[[], ProxySyncResult] | None = None,
        fmt_fn: Callable[[Path], ProxySyncResult] | None = None,
    ) -> None:
        self._table = table
        self._routes_dir = Path(routes_dir)
        self._validate = validate_fn or _caddy_validate
        self._reload = reload_fn or _caddy_reload
        self._fmt = fmt_fn or _default_fmt_routes

    def upsert_session(self, session_id: str, upstream: str) -> None:
        if upstream:
            self._table.routes[session_id] = upstream

    def remove_session(self, session_id: str) -> None:
        self._table.routes.pop(session_id, None)

    def sync(self) -> ProxySyncResult:
        text = render_session_routes(self._table)
        target = self._routes_dir / "goblin-sessions.caddy"
        atomic_write_routes(self._routes_dir, text)
        logger.info("wrote %d session proxy routes under %s", len(self._table.routes), self._routes_dir)
        fmt = self._fmt(target)
        if not fmt.ok:
            logger.warning("caddy fmt failed: %s", fmt.stderr)
        val = self._validate()
        if not val.ok:
            logger.error("caddy validate failed: %s", val.stderr)
            return val
        return self._reload()


def _caddy_validate() -> ProxySyncResult:
    try:
        proc = subprocess.run(
            [
                "docker",
                "exec",
                DEFAULT_PROXY_CONTAINER,
                "caddy",
                "validate",
                "--config",
                CONTAINER_CADDYFILE,
            ],
            capture_output=True,
            timeout=30,
            text=True,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return ProxySyncResult(ok=False, stderr=str(exc))
    err = (proc.stderr or proc.stdout or "").strip()
    if proc.returncode != 0:
        return ProxySyncResult(ok=False, stderr=err)
    return ProxySyncResult(ok=True)


def _caddy_reload() -> ProxySyncResult:
    argv = build_caddy_reload_argv(
        caddy_executable_prefix=["docker", "exec", DEFAULT_PROXY_CONTAINER, "caddy"],
        config_path=CONTAINER_CADDYFILE,
        admin_socket=CONTAINER_ADMIN_SOCKET,
    )
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=30, text=True)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return ProxySyncResult(ok=False, stderr=str(exc))
    err = (proc.stderr or proc.stdout or "").strip()
    if proc.returncode != 0:
        return ProxySyncResult(ok=False, stderr=err)
    return ProxySyncResult(ok=True)


def render_caddyfile(
    *,
    bind_host: str,
    https_port: int,
    tls_cert: str | None = None,
    tls_key: str | None = None,
    control_upstream: str | None = None,
    session_routes_file: str | None = None,
    admin_socket: str | None = None,
) -> str:
    tmpl_path = Path(__file__).resolve().parents[1] / "deploy" / "Caddyfile.tmpl"
    raw = tmpl_path.read_text(encoding="utf-8")
    return Template(raw).safe_substitute(
        BIND_HOST=bind_host,
        HTTPS_PORT=str(int(https_port)),
        TLS_CERT=tls_cert or CONTAINER_TLS_CERT,
        TLS_KEY=tls_key or CONTAINER_TLS_KEY,
        CONTROL_UPSTREAM=control_upstream or CONTROL_UPSTREAM_UNIX,
        SESSION_ROUTES_FILE=session_routes_file or CONTAINER_ROUTES_FILE,
        ADMIN_SOCKET=admin_socket or CONTAINER_ADMIN_SOCKET,
    )