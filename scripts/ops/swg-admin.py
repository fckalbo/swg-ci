#!/usr/bin/env python3
"""SWG operator/admin CLI for sidecar REST operations and break-glass tasks."""

from __future__ import annotations

import argparse
import getpass
import hmac
import json
import mimetypes
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import warnings
from pathlib import Path
from typing import Any, Callable, Iterable

warnings.filterwarnings("ignore", category=DeprecationWarning, message=".*crypt.*")
try:
    import crypt
except ImportError:  # pragma: no cover - crypt is expected on appliance Linux.
    crypt = None


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts" / "ops"))
import swg_cli_support as cli_support  # noqa: E402

LICENSE_DIR = ROOT / "config" / "license"
LICENSE_PRIV = LICENSE_DIR / "vendor_ed25519.pem"
LICENSE_PUB = LICENSE_DIR / "vendor_ed25519.pub"

SKU_DIR = ROOT / "config" / "sku"
SKU_ACTIVE_ENV = SKU_DIR / "active.env"
VALID_SKUS = (25, 50, 100, 300, 500)
_SKU_RUNTIME_KEYS = (
    "SWG_SKU",
    "SWG_PACK_TYPE",
    "SWG_MAX_USERS",
    "GUNICORN_WORKERS",
    "RBI_MAX_SESSIONS",
    "COMPOSE_PROFILE",
)
_LDAP_SECRET_KEYS = frozenset(
    {
        "bind_password",
        "bindpassword",
        "bind_credential",
        "bindcredential",
        "password",
        "secret",
        "client_secret",
        "clientsecret",
        "current_password",
        "confirm_password",
    }
)
_PASSWORD_OK_KEYS = frozenset({"password_set", "bind_password_set"})
_SSH_MODES = ("off", "readonly", "breakglass")

REDIS_CONTAINER = os.getenv("SWG_REDIS_CONTAINER", "swg-project-redis-master-1")
SIDECAR_BASE = os.getenv("SWG_ADMIN_URL", "http://127.0.0.1:8010").rstrip("/")

JWT_SUB = os.getenv("SWG_ADMIN_SUB", "swg-admin-cli")
JWT_TENANT = os.getenv("SWG_ADMIN_TENANT", "global")
JWT_AUDIENCE = os.getenv("SWG_ADMIN_AUDIENCE", "swg-admin-api")

JOB_POLL_INTERVAL = float(os.getenv("SWG_ADMIN_POLL_INTERVAL", "2.0"))
JOB_POLL_TIMEOUT = float(os.getenv("SWG_ADMIN_POLL_TIMEOUT", "600.0"))

_REPL_BEARER = ""
_USE_TOKEN_CACHE = os.getenv("SWG_CLI_TOKEN_CACHE", "1") != "0"

_REDOS_SUSPICIOUS = re.compile(
    r"(\([^)]*[+*?][^)]*\)[+*?])|(\([^)]*\|[^)]*\)[+*?])|(\(\?\=|\(\?\!)",
    re.IGNORECASE,
)
_REDOS_CANARY = "a" * 32 + "!"


def _normalize_roles_csv(raw: str) -> str:
    parts = [x.strip() for x in (raw or "").split(",") if x.strip()]
    deduped: list[str] = []
    seen: set[str] = set()
    for role in parts:
        if role not in seen:
            deduped.append(role)
            seen.add(role)
    return ",".join(deduped)


def _roles_set_from_csv(raw: str) -> set[str]:
    return {x.strip() for x in (raw or "").split(",") if x.strip()}


JWT_ROLES = _normalize_roles_csv(
    os.getenv("SWG_CLI_ROLES") or os.getenv("SWG_ADMIN_ROLES", "admin,policy_editor,auditor")
)


def _json_dumps(payload: Any) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _status_to_code(http_status: int) -> int:
    if 200 <= http_status < 300:
        return 0
    if http_status == -1:
        return 2
    return 1


def _build_url(path: str, query: dict[str, Any] | None = None) -> str:
    p = path if path.startswith("/") else f"/{path}"
    url = f"{SIDECAR_BASE}{p}"
    if query:
        q = {k: v for k, v in query.items() if v is not None and str(v) != ""}
        if q:
            url = f"{url}?{urllib.parse.urlencode(q)}"
    return url


def _decode_json_or_text(raw: bytes) -> Any:
    text = raw.decode("utf-8", errors="replace")
    if not text:
        return {}
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"detail": text}


def _http_raw(
    method: str,
    path: str,
    *,
    body: dict[str, Any] | list[Any] | bytes | str | None = None,
    token: str = "",
    query: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 30.0,
) -> tuple[int, dict[str, str], bytes]:
    """Perform a raw HTTP request and return (status, headers, body)."""
    data: bytes | None = None
    req_headers = {
        "Accept": "application/json, text/plain;q=0.9, */*;q=0.8",
    }
    if headers:
        req_headers.update(headers)

    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = body

    if token:
        req_headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(
        _build_url(path, query=query),
        data=data,
        headers=req_headers,
        method=method.upper(),
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as exc:
        payload = exc.read() if exc.fp else b""
        return exc.code, dict(exc.headers.items()) if exc.headers else {}, payload
    except urllib.error.URLError as exc:
        return 0, {}, str(exc.reason).encode("utf-8", errors="replace")


def _http_json(
    method: str,
    path: str,
    body: dict[str, Any] | list[Any] | None = None,
    token: str = "",
    *,
    query: dict[str, Any] | None = None,
    timeout: float = 30.0,
) -> tuple[int, Any]:
    """Perform an HTTP request and parse JSON body when possible."""
    status, _headers, raw = _http_raw(
        method,
        path,
        body=body,
        token=token,
        query=query,
        timeout=timeout,
    )
    return status, _decode_json_or_text(raw)


def _content_disposition_filename(headers: dict[str, str]) -> str | None:
    cd = headers.get("Content-Disposition") or headers.get("content-disposition") or ""
    if not cd:
        return None
    fn_star = re.search(r"filename\*=UTF-8''([^;]+)", cd, flags=re.IGNORECASE)
    if fn_star:
        return urllib.parse.unquote(fn_star.group(1).strip())
    fn_plain = re.search(r'filename="?([^";]+)"?', cd, flags=re.IGNORECASE)
    if fn_plain:
        return fn_plain.group(1).strip()
    return None


def _http_download(
    method: str,
    path: str,
    *,
    output_path: str | None = None,
    token: str = "",
    query: dict[str, Any] | None = None,
    body: dict[str, Any] | list[Any] | bytes | str | None = None,
    timeout: float = 600.0,
    default_filename: str = "download.bin",
) -> tuple[int, Any]:
    """Stream a binary/text payload to disk (handles large chunked responses)."""
    data: bytes | None = None
    req_headers = {
        "Accept": "application/json, text/plain;q=0.9, */*;q=0.8",
    }
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = body
    if token:
        req_headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(
        _build_url(path, query=query),
        data=data,
        headers=req_headers,
        method=method.upper(),
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
            headers = dict(resp.headers.items())
            if not (200 <= status < 300):
                return status, _decode_json_or_text(resp.read())

            if output_path:
                destination = Path(output_path).expanduser().resolve()
            else:
                hinted = _content_disposition_filename(headers) or default_filename
                destination = Path(hinted).expanduser().resolve()

            destination.parent.mkdir(parents=True, exist_ok=True)
            total = 0
            with destination.open("wb") as fh:
                while True:
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    fh.write(chunk)
                    total += len(chunk)
            return status, {"saved_to": str(destination), "bytes": total}
    except urllib.error.HTTPError as exc:
        payload = exc.read() if exc.fp else b""
        return exc.code, _decode_json_or_text(payload)
    except urllib.error.URLError as exc:
        return 0, {"detail": str(exc.reason)}


def _http_multipart_upload(
    method: str,
    path: str,
    *,
    file_path: str,
    token: str = "",
    query: dict[str, Any] | None = None,
    file_field: str = "file",
    extra_fields: dict[str, str] | None = None,
    timeout: float = 120.0,
) -> tuple[int, Any]:
    """Upload one file using multipart/form-data via urllib."""
    source = Path(file_path).expanduser().resolve()
    if not source.is_file():
        return 2, {"detail": f"file not found: {source}"}

    boundary = f"----swg-admin-{uuid.uuid4().hex}"
    mime = mimetypes.guess_type(source.name)[0] or "application/octet-stream"
    raw = source.read_bytes()

    chunks: list[bytes] = []
    if extra_fields:
        for k, v in extra_fields.items():
            chunks.append(f"--{boundary}\r\n".encode("utf-8"))
            chunks.append(
                f'Content-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode("utf-8")
            )

    chunks.append(f"--{boundary}\r\n".encode("utf-8"))
    chunks.append(
        (
            f'Content-Disposition: form-data; name="{file_field}"; filename="{source.name}"\r\n'
            f"Content-Type: {mime}\r\n\r\n"
        ).encode("utf-8")
    )
    chunks.append(raw)
    chunks.append(b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
    body = b"".join(chunks)

    status, _headers, response_raw = _http_raw(
        method,
        path,
        body=body,
        token=token,
        query=query,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        timeout=timeout,
    )
    return status, _decode_json_or_text(response_raw)


def _admin_jwt(roles: str | None = None) -> str:
    """Mint a local admin JWT using scripts/identity/generate_jwt.py."""
    role_csv = _normalize_roles_csv(roles if roles is not None else JWT_ROLES)
    key_path = ROOT / "config" / "jwt" / "private.pem"
    jwt_script = ROOT / "scripts" / "identity" / "generate_jwt.py"
    if not key_path.is_file():
        return ""
    if not jwt_script.is_file():
        return ""

    proc = subprocess.run(
        [
            sys.executable,
            str(jwt_script),
            "--sub",
            JWT_SUB,
            "--tenant_id",
            JWT_TENANT,
            "--roles",
            role_csv,
            "--private_key_path",
            str(key_path),
            "--audience",
            JWT_AUDIENCE,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        return ""
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    return lines[-1] if lines else ""


def _roles_satisfy(required: str | None, cached_roles_csv: str) -> bool:
    """True when cached JWT roles include every role required for this call."""
    if not required:
        return True
    return _roles_set_from_csv(required).issubset(_roles_set_from_csv(cached_roles_csv))


def _resolve_bearer_token(roles: str | None = None) -> str:
    """Prefer REPL/OIDC session token, then ~/.swg/token cache, then mint local JWT."""
    global _REPL_BEARER
    if _REPL_BEARER:
        return _REPL_BEARER
    effective_roles = roles if roles is not None else JWT_ROLES
    if _USE_TOKEN_CACHE:
        cached, cached_roles = cli_support.load_cached_token()
        if cached and _roles_satisfy(effective_roles, cached_roles or JWT_ROLES):
            return cached
    return _admin_jwt(effective_roles)


def _cache_minted_token(token: str) -> None:
    if token and _USE_TOKEN_CACHE:
        cli_support.save_cached_token(token, JWT_ROLES)


def _require_confirm(confirmed: bool, action: str) -> None:
    """Raise when a destructive action did not include --confirm."""
    if not confirmed:
        raise ValueError(f"{action} is destructive; re-run with --confirm")


def _poll_job(
    fetch_status: Callable[[], tuple[int, Any]],
    *,
    timeout_seconds: float | None = None,
    interval_seconds: float | None = None,
    done_states: Iterable[str] = ("done", "completed", "success"),
    error_states: Iterable[str] = ("error", "failed", "timeout"),
) -> tuple[int, Any]:
    """Poll a job status endpoint until terminal state, timeout, or HTTP failure."""
    timeout_s = JOB_POLL_TIMEOUT if timeout_seconds is None else timeout_seconds
    interval_s = JOB_POLL_INTERVAL if interval_seconds is None else interval_seconds
    deadline = time.monotonic() + max(1.0, timeout_s)
    done = {x.lower() for x in done_states}
    errors = {x.lower() for x in error_states}
    last_marker: tuple[Any, ...] | None = None
    last_payload: Any = {}

    while True:
        status, payload = fetch_status()
        last_payload = payload
        if status >= 400 or status == 0:
            return status, payload

        state = ""
        phase = ""
        msg = ""
        if isinstance(payload, dict):
            state = str(payload.get("status") or payload.get("state") or "").strip().lower()
            phase = str(payload.get("phase") or "").strip()
            msg = str(payload.get("message") or payload.get("detail") or "").strip()

        marker = (status, state, phase, msg)
        if marker != last_marker:
            human = f"poll status={status}"
            if state:
                human += f" state={state}"
            if phase:
                human += f" phase={phase}"
            if msg:
                human += f" message={msg[:160]}"
            print(human)
            last_marker = marker

        if state and state in done:
            return status, payload
        if state and state in errors:
            return status, payload

        if time.monotonic() >= deadline:
            return 408, {"detail": "job polling timed out", "last": last_payload}
        time.sleep(max(0.2, interval_s))


def _require_token(roles: str | None = None) -> str:
    token = _resolve_bearer_token(roles)
    if not token:
        raise RuntimeError(
            "could not obtain admin token; run 'login' in REPL, set config/jwt/private.pem, "
            "or pass suitable --roles"
        )
    return token


def _json_call_and_print(
    method: str,
    path: str,
    *,
    body: dict[str, Any] | list[Any] | None = None,
    query: dict[str, Any] | None = None,
    auth: bool = True,
    timeout: float = 30.0,
) -> int:
    return _json_call_with_roles(
        method,
        path,
        body=body,
        query=query,
        auth=auth,
        timeout=timeout,
    )


def _json_call_with_roles(
    method: str,
    path: str,
    *,
    body: dict[str, Any] | list[Any] | None = None,
    query: dict[str, Any] | None = None,
    auth: bool = True,
    roles: str | None = None,
    timeout: float = 30.0,
) -> int:
    token = ""
    if auth:
        try:
            token = _require_token(roles)
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    status, payload = _http_json(method, path, body=body, token=token, query=query, timeout=timeout)
    _json_dumps(payload)
    return _status_to_code(status)


def _load_redis_password() -> str:
    env_path = ROOT / ".env"
    if env_path.is_file():
        for line in env_path.read_text(encoding="utf-8").splitlines():
            if line.startswith("REDIS_PASSWORD="):
                return line.split("=", 1)[1].strip()
    return os.getenv("REDIS_PASSWORD", "")


def _redis_cli(*args: str) -> tuple[int, str]:
    pw = _load_redis_password()
    cmd = ["docker", "exec", REDIS_CONTAINER, "redis-cli"]
    if pw:
        cmd.extend(["-a", pw])
    cmd.extend(args)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    out = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode, out.strip()


def _redis_scan_delete(pattern: str) -> int:
    """Delete keys matching pattern via SCAN."""
    deleted = 0
    cursor = "0"
    while True:
        code, out = _redis_cli("SCAN", cursor, "MATCH", pattern, "COUNT", "500")
        if code != 0:
            raise RuntimeError(f"Redis SCAN failed: {out}")
        lines = out.splitlines()
        if not lines:
            break
        cursor = lines[0].strip()
        for key in lines[1:]:
            key = key.strip()
            if not key:
                continue
            dc, _dout = _redis_cli("DEL", key)
            if dc == 0:
                deleted += 1
        if cursor == "0":
            break
    return deleted


def cmd_show_certs(_args: argparse.Namespace) -> int:
    return _json_call_and_print("GET", "/admin/certificates/status")


def cmd_show_notifications(args: argparse.Namespace) -> int:
    if getattr(args, "policy", False):
        return _json_call_and_print("GET", "/admin/notifications/policy")
    return _json_call_and_print("GET", "/admin/notifications")


def _redact_secrets(payload: Any) -> Any:
    """Drop bind passwords and sibling secrets before printing LDAP/SSH JSON."""
    if isinstance(payload, dict):
        out: dict[str, Any] = {}
        for key, value in payload.items():
            normalized = str(key).lower().replace("-", "_")
            hide = normalized in _LDAP_SECRET_KEYS or (
                "password" in normalized and normalized not in _PASSWORD_OK_KEYS
            )
            if hide:
                out[key] = "***"
            else:
                out[key] = _redact_secrets(value)
        return out
    if isinstance(payload, list):
        return [_redact_secrets(item) for item in payload]
    return payload


def computers_dn_from_users_dn(users_dn: str) -> str:
    """Derive the computers search base from the configured users DN (AD lab layout)."""
    dn = (users_dn or "").strip()
    if ",OU=Users," in dn:
        return dn.replace(",OU=Users,", ",OU=Computers,", 1)
    if dn.upper().startswith("OU=USERS,"):
        return "OU=Computers," + dn[len("OU=Users,") :]
    return dn


def cmd_show_license(_args: argparse.Namespace) -> int:
    return _json_call_and_print("GET", "/admin/license/status")


def cmd_show_identity_ldap(_args: argparse.Namespace) -> int:
    try:
        token = _require_token("admin")
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    status, payload = _http_json("GET", "/admin/identity/ldap", token=token)
    _json_dumps(_redact_secrets(payload))
    return _status_to_code(status)


def cmd_show_identity_team_rules(_args: argparse.Namespace) -> int:
    """ff_2: GET /api/v1/admin/identity/team-rules — not SSO/MFA replace."""
    return _json_call_and_print("GET", "/api/v1/admin/identity/team-rules")


def cmd_configure_identity_team_rule(args: argparse.Namespace) -> int:
    _require_confirm(bool(getattr(args, "confirm", False)), "configure identity team-rule")
    body = {
        "group": (getattr(args, "group", None) or "").strip(),
        "action": (getattr(args, "action", None) or "").strip(),
        "note": (getattr(args, "note", None) or "").strip(),
    }
    return _json_call_and_print("PUT", "/api/v1/admin/identity/team-rules", body=body)


def cmd_configure_identity_login_smoke(args: argparse.Namespace) -> int:
    """POST /admin/identity/ldap/login-smoke — LDAP_TEST_USER/PASSWORD (never argv password)."""
    try:
        token = _require_token("admin")
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    username = (getattr(args, "username", None) or os.environ.get("LDAP_TEST_USER") or "").strip()
    password = (os.environ.get("LDAP_TEST_PASSWORD") or "").strip()
    if not password:
        try:
            password = getpass.getpass("LDAP test user password: ").strip()
        except Exception:
            password = ""
    if not username:
        print("error: set --username or LDAP_TEST_USER", file=sys.stderr)
        return 2
    if not password:
        print("error: set LDAP_TEST_PASSWORD or enter at prompt", file=sys.stderr)
        return 2
    status, payload = _http_json(
        "POST",
        "/admin/identity/ldap/login-smoke",
        token=token,
        body={"username": username, "password": password},
    )
    safe = _redact_secrets(payload if isinstance(payload, dict) else {"detail": payload})
    if isinstance(safe, dict):
        safe.pop("password", None)
    _json_dumps(safe)
    return _status_to_code(status)


def cmd_configure_identity_ldap_test(args: argparse.Namespace) -> int:
    """POST /admin/identity/ldap/test — password from env/prompt only (never argv)."""
    try:
        token = _require_token("admin")
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    password = (os.environ.get("LDAP_BIND_PASSWORD") or os.environ.get("LDAP_TEST_PASSWORD") or "").strip()
    if not password:
        try:
            password = getpass.getpass("LDAP bind password: ").strip()
        except Exception:
            password = ""
    if not password:
        print("error: set LDAP_BIND_PASSWORD (or LDAP_TEST_PASSWORD) or enter at prompt", file=sys.stderr)
        return 2
    body: dict[str, Any] = {
        "connection_url": (getattr(args, "connection_url", None) or "").strip(),
        "bind_dn": (getattr(args, "bind_dn", None) or "").strip(),
        "users_dn": (getattr(args, "users_dn", None) or "").strip(),
        "user_object_class": (getattr(args, "user_object_class", None) or "user").strip(),
        "use_start_tls": bool(getattr(args, "start_tls", False)),
        "bind_password": password,
    }
    if not body["connection_url"] or not body["bind_dn"] or not body["users_dn"]:
        # Fill from current federation when flags omitted.
        _st, cur = _http_json("GET", "/admin/identity/ldap", token=token)
        if isinstance(cur, dict):
            body["connection_url"] = body["connection_url"] or str(cur.get("connection_url") or "").strip()
            body["bind_dn"] = body["bind_dn"] or str(cur.get("bind_dn") or "").strip()
            body["users_dn"] = body["users_dn"] or str(cur.get("users_dn") or "").strip()
            if not getattr(args, "user_object_class", None):
                body["user_object_class"] = str(cur.get("user_object_class") or "user").strip()
            if not getattr(args, "start_tls", False):
                body["use_start_tls"] = bool(cur.get("use_start_tls"))
    if not body["connection_url"] or not body["bind_dn"] or not body["users_dn"]:
        print("error: need --connection-url/--bind-dn/--users-dn or a saved federation", file=sys.stderr)
        return 2
    status, payload = _http_json("POST", "/admin/identity/ldap/test", token=token, body=body)
    safe = _redact_secrets(payload if isinstance(payload, dict) else {"detail": payload})
    if isinstance(safe, dict):
        safe.pop("bind_password", None)
    _json_dumps(safe)
    return _status_to_code(status)


def cmd_show_identity_computers(args: argparse.Namespace) -> int:
    """GET /admin/directory/computers and attach inferred or explicit computers_dn."""
    try:
        token = _require_token()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    query: dict[str, Any] = {}
    search = (getattr(args, "search", None) or "").strip()
    if search:
        query["search"] = search
    status, payload = _http_json(
        "GET",
        "/admin/directory/computers",
        token=token,
        query=query or None,
    )
    _ldap_status, ldap_payload = _http_json("GET", "/admin/identity/ldap", token=token)
    if not isinstance(payload, dict):
        payload = {"detail": payload}
    out = dict(payload)
    explicit = str(out.get("computers_dn") or "").strip()
    users_dn = str(out.get("users_dn") or "").strip()
    if isinstance(ldap_payload, dict):
        if not users_dn:
            users_dn = str(ldap_payload.get("users_dn") or "").strip()
        if not explicit:
            explicit = str(ldap_payload.get("computers_dn") or "").strip()
    if users_dn:
        out.setdefault("users_dn", users_dn)
    if explicit:
        out["computers_dn"] = explicit
        if not str(out.get("computers_dn_source") or "").strip():
            out["computers_dn_source"] = "explicit"
    elif users_dn:
        out["computers_dn"] = computers_dn_from_users_dn(users_dn)
        out["computers_dn_source"] = "inferred"
    else:
        out.setdefault("computers_dn", "")
        out.setdefault("computers_dn_source", "")
    _json_dumps(_redact_secrets(out))
    return _status_to_code(status)


def cmd_show_ssh(_args: argparse.Namespace) -> int:
    try:
        token = _require_token("admin")
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    status, payload = _http_json("GET", "/admin/preferences/ssh", token=token)
    _json_dumps(_redact_secrets(payload))
    return _status_to_code(status)


def cmd_show_admin_ui(_args: argparse.Namespace) -> int:
    try:
        token = _require_token("admin")
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    status, payload = _http_json("GET", "/admin/preferences/admin-ui", token=token, timeout=30.0)
    _json_dumps(_redact_secrets(payload))
    return _status_to_code(status)


def cmd_configure_admin_ui_scheme(args: argparse.Namespace) -> int:
    scheme = (getattr(args, "scheme", None) or "").strip().lower()
    if scheme != "https":
        print(
            "error: HTTP is a timed hatch, not a permanent scheme; use configure admin-ui hatch --hours N",
            file=sys.stderr,
        )
        return 2
    if not getattr(args, "confirm", False):
        print("error: switching to HTTPS is a deploy; re-run with --confirm", file=sys.stderr)
        return 2
    try:
        token = _require_token("admin")
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    status, payload = _http_json(
        "PUT",
        "/admin/preferences/admin-ui",
        body={"scheme": "https", "confirm": True},
        token=token,
        timeout=120.0,
    )
    _json_dumps(_redact_secrets(payload))
    return _status_to_code(status)


def cmd_configure_admin_ui_hatch(args: argparse.Namespace) -> int:
    hours = float(getattr(args, "hours", 2.0) or 2.0)
    if hours < 0.25 or hours > 24.0:
        print("error: --hours must be between 0.25 and 24", file=sys.stderr)
        return 2
    try:
        token = _require_token("admin")
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    status, payload = _http_json(
        "PUT",
        "/admin/preferences/admin-ui",
        body={"hatch_hours": hours},
        token=token,
        timeout=120.0,
    )
    _json_dumps(_redact_secrets(payload))
    return _status_to_code(status)


def cmd_configure_ssh_mode(args: argparse.Namespace) -> int:
    """PUT /admin/preferences/ssh — mode only. Never send or print passwords."""
    mode = (getattr(args, "mode", None) or "").strip().lower()
    if mode not in _SSH_MODES:
        print("error: --mode must be off, readonly, or breakglass", file=sys.stderr)
        return 2
    hours = float(getattr(args, "hours", 2.0) or 2.0)
    try:
        token = _require_token("admin")
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    status, payload = _http_json(
        "PUT",
        "/admin/preferences/ssh",
        body={"mode": mode, "hours": hours},
        token=token,
    )
    _json_dumps(_redact_secrets(payload))
    return _status_to_code(status)


def cmd_show_endpoints(args: argparse.Namespace) -> int:
    return _json_call_and_print(
        "GET",
        "/admin/endpoints",
        query={
            "skip": getattr(args, "skip", 0),
            "limit": getattr(args, "limit", 100),
            "status": getattr(args, "status", "all"),
        },
    )


def cmd_show_dlp_policy(_args: argparse.Namespace) -> int:
    return _json_call_and_print("GET", "/api/v1/admin/dlp/policy")


def cmd_show_dlp_fingerprints(_args: argparse.Namespace) -> int:
    return _json_call_and_print("GET", "/api/v1/admin/dlp/fingerprints")


def cmd_show_dlp_exceptions(_args: argparse.Namespace) -> int:
    return _json_call_and_print("GET", "/api/v1/admin/dlp/exceptions")


def cmd_show_dlp_queue(args: argparse.Namespace) -> int:
    """PR20: DLP compliance to-do queue (≠ show cases One Story; not CRM)."""
    raw = list(getattr(args, "queue_args", None) or [])
    if raw and raw[0] == "status":
        return _json_call_and_print("GET", "/api/v1/admin/dlp/queue/status")
    return _json_call_and_print(
        "GET",
        "/api/v1/admin/dlp/queue",
        query={"limit": int(getattr(args, "limit", 50) or 50)},
    )


def cmd_configure_dlp_queue(args: argparse.Namespace) -> int:
    """PR20 + ff_15: transition queue / seed / assign / false-alarm. Mutates require --confirm."""
    sub = getattr(args, "dlp_queue_cmd", None) or "set"
    if sub == "seed":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure dlp queue seed")
        body = {
            "triggered_rule": getattr(args, "rule", None) or "pr20.queue.seed",
            "dest_host": getattr(args, "dest_host", None) or "seed.pr20.lab",
            "user_id": getattr(args, "user_id", None) or "pr20-seed-user",
            "notes": getattr(args, "notes", None) or "PR20 queue seed",
        }
        return _json_call_and_print("POST", "/api/v1/admin/dlp/queue/seed", body=body)
    if sub in ("set", "assign", "false-alarm", "resolve"):
        _require_confirm(bool(getattr(args, "confirm", False)), f"configure dlp queue {sub}")
        event_id = (getattr(args, "event_id", None) or "").strip()
        if not event_id:
            print("error: --event-id required", file=sys.stderr)
            return 2
        body: dict[str, Any] = {}
        notes = getattr(args, "notes", None)
        assignee = getattr(args, "assignee", None)
        if sub == "assign":
            body["case_status"] = "under_review"
            if not (assignee or "").strip():
                print("error: --assignee required for assign", file=sys.stderr)
                return 2
            body["assignee"] = assignee
            if notes is not None:
                body["notes"] = notes
        elif sub == "false-alarm":
            if not (notes or "").strip():
                print("error: --notes required for false-alarm", file=sys.stderr)
                return 2
            body["false_alarm"] = True
            body["notes"] = notes
        elif sub == "resolve":
            if not (notes or "").strip():
                print("error: --notes required for resolve", file=sys.stderr)
                return 2
            body["case_status"] = "resolved"
            body["notes"] = notes
            if assignee is not None:
                body["assignee"] = assignee
        else:
            status = (getattr(args, "status", None) or "").strip()
            if not status:
                print("error: --status required", file=sys.stderr)
                return 2
            body["case_status"] = status
            if notes is not None:
                body["notes"] = notes
            if assignee is not None:
                body["assignee"] = assignee
        return _json_call_and_print(
            "PATCH",
            f"/api/v1/admin/dlp/events/{event_id}/case",
            body=body,
        )
    print(f"error: unknown configure dlp queue command: {sub}", file=sys.stderr)
    return 2


def cmd_show_runbooks(_args: argparse.Namespace) -> int:
    return _json_call_and_print("GET", "/api/v1/admin/runbooks")


def cmd_show_runbook_runs(_args: argparse.Namespace) -> int:
    return _json_call_and_print("GET", "/api/v1/admin/runbooks/runs")


def cmd_run_runbook(args: argparse.Namespace) -> int:
    """ff_4 slim: POST /api/v1/admin/runbooks/run — static YAML only; --confirm required."""
    _require_confirm(bool(getattr(args, "confirm", False)), "run runbook")
    name = (getattr(args, "name", None) or "").strip()
    if not name:
        print("error: runbook name required", file=sys.stderr)
        return 2
    return _json_call_and_print(
        "POST",
        "/api/v1/admin/runbooks/run",
        body={"name": name, "confirm": True},
    )


def cmd_show_scan(args: argparse.Namespace) -> int:
    """ClamAV / file scanning (≠ DLP)."""
    if args.show_scan_cmd == "status":
        return _json_call_and_print("GET", "/api/v1/admin/scan/status")
    print(f"error: unknown show scan command: {args.show_scan_cmd}", file=sys.stderr)
    return 2


def cmd_show_dns_blocks(_args: argparse.Namespace) -> int:
    """Blocky Amastan denylist (≠ show network dns resolvers)."""
    return _json_call_and_print("GET", "/api/v1/admin/dns/blocks")


def cmd_show_dns_status(_args: argparse.Namespace) -> int:
    return _json_call_and_print("GET", "/api/v1/admin/dns/status")


def cmd_show_intel_status(args: argparse.Namespace) -> int:
    """GET /api/v1/intel/status — optional --freshness focuses print on feeds."""
    code = _json_call_and_print("GET", "/api/v1/intel/status")
    if bool(getattr(args, "freshness", False)) and code == 0:
        # already printed full JSON; freshness flag is documentation for operators
        pass
    return code


def cmd_show_phish(args: argparse.Namespace) -> int:
    """GET /api/v1/security/phish/status|patterns — trap-page warn honesty (not Safe Browsing)."""
    raw = list(getattr(args, "phish_args", None) or [])
    if raw and raw[0] == "patterns":
        return _json_call_and_print("GET", "/api/v1/security/phish/patterns")
    return _json_call_and_print("GET", "/api/v1/security/phish/status")


def cmd_configure_phish_check(args: argparse.Namespace) -> int:
    """POST /api/v1/security/phish/check — warn-only probe."""
    url = (getattr(args, "url", None) or "").strip()
    if not url:
        print("error: url required", file=sys.stderr)
        return 2
    include_html = bool(getattr(args, "include_html", False))
    return _json_call_and_print(
        "POST",
        "/api/v1/security/phish/check",
        body={"url": url, "include_html": include_html},
    )


def cmd_show_shadow_it(args: argparse.Namespace) -> int:
    """PR17c: Shadow IT status / ledger / accepts (Licensed; not full SaaS API CASB)."""
    sub = getattr(args, "show_shadow_it_cmd", None) or "status"
    if sub == "status":
        return _json_call_and_print("GET", "/admin/shadow-it/status")
    if sub == "ledger":
        return _json_call_and_print("GET", "/admin/shadow-it/ledger")
    if sub == "accepts":
        return _json_call_and_print("GET", "/admin/shadow-it/accepts")
    print(f"error: unknown show shadow-it command: {sub}", file=sys.stderr)
    return 2


def cmd_configure_shadow_it(args: argparse.Namespace) -> int:
    """PR17c: configure shadow-it accept --confirm."""
    sub = getattr(args, "shadow_it_cmd", None)
    if sub == "accept":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure shadow-it accept")
        host = (getattr(args, "host", None) or "").strip()
        reason = (getattr(args, "reason", None) or "").strip()
        template = (getattr(args, "template", None) or "accept_risk").strip()
        if not host or not reason:
            print("error: --host and --reason required", file=sys.stderr)
            return 2
        return _json_call_and_print(
            "POST",
            "/admin/shadow-it/accept",
            body={"host": host, "reason": reason, "template": template},
        )
    if sub == "action":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure shadow-it action")
        host = (getattr(args, "host", None) or "").strip()
        reason = (getattr(args, "reason", None) or "").strip()
        action = (getattr(args, "action", None) or "").strip()
        if not host or not reason or not action:
            print("error: --host --action and --reason required", file=sys.stderr)
            return 2
        return _json_call_and_print(
            "POST",
            "/admin/shadow-it/action",
            body={"host": host, "reason": reason, "action": action},
        )
    print(f"error: unknown configure shadow-it command: {sub}", file=sys.stderr)
    return 2


def cmd_show_siem(_args: argparse.Namespace) -> int:
    """PR16: log-export / SIEM sink status (off-box only; not a SIEM replacement)."""
    return _json_call_and_print("GET", "/admin/integrations/log-export")


def cmd_show_webhooks(args: argparse.Namespace) -> int:
    """PR26 outbound + BG-6 inbound status (not a SOAR platform)."""
    sub = getattr(args, "show_webhooks_cmd", None)
    if sub == "inbound":
        # Full status includes inbound nested object.
        return _json_call_and_print("GET", "/api/v1/security/webhooks/status")
    return _json_call_and_print("GET", "/api/v1/security/webhooks/status")


def cmd_show_mail_pack(_args: argparse.Namespace) -> int:
    """BG-4: optional Rspamd pack status (off by default; not on-box mail)."""
    return _json_call_and_print("GET", "/api/v1/security/mail-pack")


def cmd_show_urlvet_pack(_args: argparse.Namespace) -> int:
    """BG-11: optional url.vet pack status (off by default; not Safe Browsing)."""
    return _json_call_and_print("GET", "/api/v1/security/urlvet-pack")


def cmd_show_compliance(args: argparse.Namespace) -> int:
    """PR29: suspected unproxied list (signal only — not bypass prevention)."""
    sub = getattr(args, "show_compliance_cmd", None) or "proxy"
    if sub == "proxy":
        return _json_call_and_print("GET", "/api/v1/security/proxy-compliance/status")
    print(f"error: unknown show compliance command: {sub}", file=sys.stderr)
    return 2


def cmd_configure_compliance(args: argparse.Namespace) -> int:
    """PR29: configure compliance proxy seed|ignore --confirm."""
    sub = getattr(args, "compliance_cmd", None)
    if sub != "proxy":
        print(f"error: unknown configure compliance command: {sub}", file=sys.stderr)
        return 2
    action = getattr(args, "compliance_proxy_cmd", None)
    if action == "seed":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure compliance proxy seed")
        body = {
            "client_ip": getattr(args, "client_ip", "") or "",
            "qname": getattr(args, "qname", "") or getattr(args, "host", "") or "",
            "proxy_matched": bool(getattr(args, "proxy_matched", False)),
            "device_id": getattr(args, "device_id", None) or None,
        }
        return _json_call_and_print("POST", "/api/v1/security/proxy-compliance/seed", body=body)
    if action == "ignore":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure compliance proxy ignore")
        body = {
            "client_ip": getattr(args, "client_ip", "") or "",
            "qname": getattr(args, "qname", "") or getattr(args, "host", "") or "",
        }
        return _json_call_and_print("POST", "/api/v1/security/proxy-compliance/ignore", body=body)
    print(f"error: unknown configure compliance proxy action: {action}", file=sys.stderr)
    return 2


def cmd_configure_webhooks(args: argparse.Namespace) -> int:
    """PR26 notify|clear|test + BG-6 inbound accept|clear --confirm."""
    sub = getattr(args, "webhooks_cmd", None)
    if sub == "notify":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure webhooks notify")
        url = (getattr(args, "url", None) or "").strip()
        if not url:
            print("error: --url required", file=sys.stderr)
            return 2
        body: dict[str, Any] = {"url": url, "enabled": True}
        attempts = getattr(args, "max_attempts", None)
        if attempts is not None:
            body["max_attempts"] = int(attempts)
        return _json_call_and_print("POST", "/api/v1/security/webhooks/configure", body=body)
    if sub == "clear":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure webhooks clear")
        return _json_call_and_print("POST", "/api/v1/security/webhooks/clear", body={})
    if sub == "test":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure webhooks test")
        return _json_call_and_print("POST", "/api/v1/security/webhooks/test", body={})
    if sub == "inbound":
        inbound_cmd = getattr(args, "webhooks_inbound_cmd", None)
        if inbound_cmd == "accept":
            _require_confirm(bool(getattr(args, "confirm", False)), "configure webhooks inbound accept")
            body = {
                "enabled": True,
                "token": (getattr(args, "token", None) or "") or None,
            }
            return _json_call_and_print("POST", "/api/v1/security/webhooks/inbound/accept", body=body)
        if inbound_cmd == "clear":
            _require_confirm(bool(getattr(args, "confirm", False)), "configure webhooks inbound clear")
            return _json_call_and_print("POST", "/api/v1/security/webhooks/inbound/clear", body={})
        print(f"error: unknown configure webhooks inbound command: {inbound_cmd}", file=sys.stderr)
        return 2
    print(f"error: unknown configure webhooks command: {sub}", file=sys.stderr)
    return 2


def cmd_configure_pack(args: argparse.Namespace) -> int:
    """BG-4/BG-11: configure pack accept|clear --confirm (mail|urlvet)."""
    pack = (getattr(args, "pack_name", None) or "").strip().lower()
    action = getattr(args, "pack_cmd", None)
    if pack not in ("mail", "urlvet"):
        print("error: pack must be mail|urlvet", file=sys.stderr)
        return 2
    path = "/api/v1/security/mail-pack" if pack == "mail" else "/api/v1/security/urlvet-pack"
    if action == "accept":
        _require_confirm(bool(getattr(args, "confirm", False)), f"configure pack {pack} accept")
        return _json_call_and_print("POST", f"{path}/accept", body={"confirm": True})
    if action == "clear":
        _require_confirm(bool(getattr(args, "confirm", False)), f"configure pack {pack} clear")
        return _json_call_and_print("POST", f"{path}/clear", body={})
    print(f"error: unknown configure pack command: {action}", file=sys.stderr)
    return 2


def cmd_show_email(args: argparse.Namespace) -> int:
    """PR25: show email integration status (external mailer; not a mail gateway)."""
    sub = getattr(args, "show_email_cmd", None) or "integration"
    if sub == "integration":
        return _json_call_and_print("GET", "/admin/integrations/email")
    print(f"error: unknown show email command: {sub}", file=sys.stderr)
    return 2


def cmd_configure_email(args: argparse.Namespace) -> int:
    """PR25: configure email integration accept/clear/link --confirm."""
    sub = getattr(args, "email_cmd", None)
    if sub == "integration":
        int_cmd = getattr(args, "email_integration_cmd", None)
        if int_cmd == "accept":
            _require_confirm(bool(getattr(args, "confirm", False)), "configure email integration accept")
            body: dict[str, Any] = {
                "source_label": (getattr(args, "source_label", None) or "external-mailer").strip(),
                "rotate_token": bool(getattr(args, "rotate_token", False)),
            }
            token = (getattr(args, "token", None) or "").strip()
            if token:
                body["token"] = token
            return _json_call_and_print("POST", "/admin/integrations/email/accept", body=body)
        if int_cmd == "clear":
            _require_confirm(bool(getattr(args, "confirm", False)), "configure email integration clear")
            return _json_call_and_print("POST", "/admin/integrations/email/clear", body={})
        print(f"error: unknown configure email integration command: {int_cmd}", file=sys.stderr)
        return 2
    if sub == "link":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure email link")
        email_id = (getattr(args, "email_id", None) or "").strip()
        if not email_id:
            print("error: --email-id required", file=sys.stderr)
            return 2
        body = {
            "email_id": email_id,
            "message_id": (getattr(args, "message_id", None) or "").strip() or None,
            "mail_from": (getattr(args, "mail_from", None) or "").strip() or None,
            "subject": (getattr(args, "subject", None) or "").strip() or None,
            "link_url": (getattr(args, "link_url", None) or "").strip() or None,
            "host": (getattr(args, "host", None) or "").strip() or None,
            "person": (getattr(args, "person", None) or "").strip() or None,
            "trace_id": (getattr(args, "trace_id", None) or "").strip() or None,
            "summary": (getattr(args, "summary", None) or "").strip() or None,
        }
        body = {k: v for k, v in body.items() if v is not None}
        return _json_call_and_print("POST", "/api/v1/integrations/email/link", body=body)
    print(f"error: unknown configure email command: {sub}", file=sys.stderr)
    return 2


def cmd_configure_siem(args: argparse.Namespace) -> int:
    """PR16: configure syslog/webhook SIEM sink (--confirm required)."""
    if args.siem_cmd != "sink":
        print(f"error: unknown configure siem command: {args.siem_cmd}", file=sys.stderr)
        return 2
    _require_confirm(bool(getattr(args, "confirm", False)), "configure siem sink")
    body: dict[str, Any] = {
        "enabled": bool(getattr(args, "enabled", False)),
        "destination_type": getattr(args, "destination", None) or "syslog",
        "syslog_host": getattr(args, "host", None) or "",
        "syslog_port": int(getattr(args, "port", None) or 514),
        "format": getattr(args, "format", None) or "cef",
        "include_investigation_cases": not bool(getattr(args, "no_cases", False)),
    }
    if getattr(args, "webhook_url", None):
        body["webhook_url"] = args.webhook_url
        body["destination_type"] = "webhook"
    return _json_call_and_print("PUT", "/admin/integrations/log-export", body=body)


def cmd_show_cases(args: argparse.Namespace) -> int:
    """One-story investigation cases (≠ show dlp)."""
    # Supports: show cases | show cases <id> | show cases detail <id>
    raw = list(getattr(args, "case_args", None) or [])
    case_id = ""
    if raw:
        if raw[0] == "detail":
            case_id = (raw[1] if len(raw) > 1 else "").strip()
            if not case_id:
                print("error: show cases detail requires <case_id>", file=sys.stderr)
                return 2
        else:
            case_id = raw[0].strip()
    if not case_id:
        case_id = (getattr(args, "case_id", None) or "").strip()
    if case_id:
        return _json_call_and_print("GET", f"/api/v1/cases/{case_id}")
    return _json_call_and_print(
        "GET",
        "/api/v1/cases",
        query={"limit": getattr(args, "limit", 50)},
    )


def _normalize_person_cli(person: str | None) -> str | None:
    """DOMAIN/user → DOMAIN\\user (ForceCommand bash -c eats backslashes)."""
    if not person:
        return None
    p = str(person).strip()
    if not p:
        return None
    if "\\" not in p and "/" in p:
        left, _, right = p.partition("/")
        if left and right and "/" not in right:
            return f"{left}\\{right}"
    return p


def cmd_configure_cases(args: argparse.Namespace) -> int:
    if args.cases_cmd == "seed":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure cases seed")
        body = {
            "kind": getattr(args, "kind", None) or "lab.seed",
            "host": getattr(args, "host", None) or None,
            "person": _normalize_person_cli(getattr(args, "person", None) or None),
            "device_id": getattr(args, "device_id", None) or None,
            "hostname": getattr(args, "hostname", None) or None,
            "site": getattr(args, "site", None) or None,
            "sha256": getattr(args, "sha256", None) or None,
            "signature": getattr(args, "signature", None) or None,
            "verdict": getattr(args, "verdict", None) or None,
            "trace_id": getattr(args, "trace_id", None) or None,
            "summary": getattr(args, "summary", None) or "cli seed",
            "message_id": getattr(args, "message_id", None) or None,
            "mail_from": getattr(args, "mail_from", None) or None,
            "subject": getattr(args, "subject", None) or None,
            "link_url": getattr(args, "link_url", None) or None,
        }
        body = {k: v for k, v in body.items() if v}
        return _json_call_and_print("POST", "/api/v1/cases/seed", body=body)
    if args.cases_cmd == "export":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure cases export")
        case_id = (getattr(args, "case_id", None) or "").strip()
        if not case_id:
            print("error: configure cases export requires <case_id>", file=sys.stderr)
            return 2
        # W10 A37: the route answers the case ZIP itself. Save it under the name the appliance sends,
        # else case-<id>.zip, or --output; print {"saved_to", "bytes"}. A refusal saves nothing.
        try:
            token = _require_token()
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        status, payload = _http_download(
            "POST",
            f"/api/v1/cases/{case_id}/export",
            body={},
            output_path=getattr(args, "output", None) or None,
            token=token,
            default_filename=f"case-{case_id}.zip",
        )
        _json_dumps(payload)
        return _status_to_code(status)
    if args.cases_cmd == "patch":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure cases patch")
        case_id = (getattr(args, "case_id", None) or "").strip()
        if not case_id:
            print("error: configure cases patch requires --case-id", file=sys.stderr)
            return 2
        body: dict[str, Any] = {}
        st = (getattr(args, "status", None) or "").strip()
        if st:
            body["status"] = st
        person = _normalize_person_cli(getattr(args, "person", None) or None)
        if person:
            body["person"] = person
        if not body:
            print("error: configure cases patch requires --status and/or --person", file=sys.stderr)
            return 2
        # W10 A37: a false alarm needs a reason (the appliance answers 422 reason_required without one).
        reason = (getattr(args, "reason", None) or "").strip()
        if st == "false_positive" and not reason:
            print("error: configure cases patch --status false_positive requires --reason", file=sys.stderr)
            return 2
        if reason:
            body["reason"] = reason
        return _json_call_and_print("PATCH", f"/api/v1/cases/{case_id}", body=body)
    if args.cases_cmd == "action":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure cases action")
        case_id = (getattr(args, "case_id", None) or "").strip()
        action = (getattr(args, "action", None) or "").strip().lower()
        reason = (getattr(args, "reason", None) or "").strip()
        if not case_id or action not in ("notify", "false-alarm"):
            print(
                "error: configure cases action requires --case-id and "
                "notify|false-alarm (not playbook/ticketing)",
                file=sys.stderr,
            )
            return 2
        if not reason:
            print("error: --reason required", file=sys.stderr)
            return 2
        return _json_call_and_print(
            "POST",
            f"/api/v1/cases/{case_id}/actions",
            body={"action": action, "reason": reason},
        )
    print(f"error: unknown configure cases command: {args.cases_cmd}", file=sys.stderr)
    return 2


def cmd_show_ztna(args: argparse.Namespace) -> int:
    """Pomerium private apps (≠ Headscale; ≠ show network)."""
    if args.show_ztna_cmd == "status":
        return _json_call_and_print("GET", "/api/v1/ztna/status")
    if args.show_ztna_cmd == "apps":
        return _json_call_and_print("GET", "/api/v1/ztna/apps")
    print(f"error: unknown show ztna command: {args.show_ztna_cmd}", file=sys.stderr)
    return 2


def cmd_show_casb(args: argparse.Namespace) -> int:
    if args.show_casb_cmd == "status":
        return _json_call_and_print("GET", "/api/v1/security/casb/status")
    if args.show_casb_cmd == "rules":
        return _json_call_and_print("GET", "/api/v1/security/casb/rules")
    if args.show_casb_cmd == "ai-safe":
        return _json_call_and_print("GET", "/api/v1/security/casb/ai-safe")
    if args.show_casb_cmd == "ai-usage":
        if bool(getattr(args, "trend", False)):
            # PR31: full AI-safe status includes 7d trend
            return _json_call_and_print("GET", "/api/v1/security/casb/ai-safe")
        hours = int(getattr(args, "hours", 24) or 24)
        return _json_call_and_print(
            "GET", f"/api/v1/security/casb/ai-safe/usage?hours={hours}"
        )
    if args.show_casb_cmd == "ai-policies":
        return _json_call_and_print("GET", "/api/v1/security/casb/ai-safe/policies")
    print(f"error: unknown show casb command: {args.show_casb_cmd}", file=sys.stderr)
    return 2


def cmd_show_opa(args: argparse.Namespace) -> int:
    if args.show_opa_cmd == "status":
        return _json_call_and_print("GET", "/api/v1/opa/status")
    print(f"error: unknown show opa command: {args.show_opa_cmd}", file=sys.stderr)
    return 2


def cmd_show_packs(_args: argparse.Namespace) -> int:
    return _json_call_and_print("GET", "/api/v1/policy/packs")


def cmd_show_audit_bundle(args: argparse.Namespace) -> int:
    sub = getattr(args, "show_audit_bundle_cmd", None) or "status"
    if sub == "status":
        return _json_call_and_print("GET", "/api/v1/audit/bundle/status")
    if sub == "preview":
        return _json_call_and_print("GET", "/api/v1/audit/bundle/preview")
    print(f"error: unknown show audit-bundle command: {sub}", file=sys.stderr)
    return 2


def cmd_show_sites(_args: argparse.Namespace) -> int:
    return _json_call_and_print("GET", "/api/v1/fleet/sites")


def cmd_show_preflight(_args: argparse.Namespace) -> int:
    """ff_1: preflight-doctor (Envoy :80 + /ready + HOT_PATCH) then honesty status.

    Lab-verified hardening only — does not claim production sign-off or Fully secure.
    """
    import subprocess

    doctor = ROOT / "scripts" / "appliance" / "preflight-doctor.sh"
    if doctor.is_file():
        print("==> preflight-doctor (lab-verified; not production sign-off)")
        rc = subprocess.call([str(doctor)], cwd=str(ROOT))
        if rc != 0:
            return rc
    else:
        pre = ROOT / "scripts" / "appliance" / "preflight-envoy-listeners.sh"
        print("==> preflight-envoy-listeners")
        rc = subprocess.call([str(pre)], cwd=str(ROOT))
        if rc != 0:
            return rc
    print("==> show honesty")
    return cmd_show_honesty(_args)


def cmd_show_honesty(_args: argparse.Namespace) -> int:
    return _json_call_and_print("GET", "/api/v1/honesty/status")


def cmd_configure_casb(args: argparse.Namespace) -> int:
    if args.casb_cmd == "decide":
        body = {
            "host": args.host,
            "path": getattr(args, "path", None) or "/",
            "method": getattr(args, "method", None) or "GET",
        }
        cd = getattr(args, "content_disposition", None) or ""
        if cd:
            body["content_disposition"] = cd
        user = getattr(args, "user", None) or ""
        if user:
            body["user"] = user
        return _json_call_and_print("POST", "/api/v1/policy/casb", body=body)
    if args.casb_cmd == "ai-safe":
        body = {
            "host": args.host,
            "path": getattr(args, "path", None) or "/",
            "method": getattr(args, "method", None) or "GET",
        }
        return _json_call_and_print("POST", "/api/v1/policy/casb/ai-safe", body=body)
    if args.casb_cmd == "ai-policy":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure casb ai-policy")
        body = {
            "host": getattr(args, "host", None) or "",
            "template": getattr(args, "template", None) or "",
        }
        return _json_call_and_print("PUT", "/api/v1/policy/casb/ai-safe/policy", body=body)
    if args.casb_cmd == "ai-seed-usage":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure casb ai-seed-usage")
        return _json_call_and_print("POST", "/api/v1/policy/casb/ai-safe/seed-usage", body={})
    if args.casb_cmd == "app-rule":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure casb app-rule")
        body = {
            "host": getattr(args, "host", None) or "",
            "action": getattr(args, "action", None) or "allow_view",
            "path_prefix": getattr(args, "path_prefix", None) or "",
        }
        rid = getattr(args, "rule_id", None) or ""
        if rid:
            body["rule_id"] = rid
        return _json_call_and_print("PUT", "/api/v1/policy/casb/app-rule", body=body)
    print(f"error: unknown configure casb command: {args.casb_cmd}", file=sys.stderr)
    return 2


def cmd_configure_opa(args: argparse.Namespace) -> int:
    if args.opa_cmd == "evaluate":
        body = {
            "host": getattr(args, "host", None) or None,
            "user": getattr(args, "user", None) or None,
            "method": getattr(args, "method", None) or "GET",
            "device": getattr(args, "device_id", None) or None,
        }
        body = {k: v for k, v in body.items() if v}
        return _json_call_and_print("POST", "/api/v1/opa/evaluate", body=body)
    print(f"error: unknown configure opa command: {args.opa_cmd}", file=sys.stderr)
    return 2


def cmd_configure_packs(args: argparse.Namespace) -> int:
    if args.packs_cmd == "import-demo":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure packs import-demo")
        dry = bool(getattr(args, "dry_run", False))
        q = "?dry_run=true" if dry else ""
        return _json_call_and_print("POST", f"/api/v1/policy/import-pack/lab-demo{q}")
    if args.packs_cmd == "import":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure packs import")
        dry = bool(getattr(args, "dry_run", False))
        confirm_removes = bool(getattr(args, "confirm_removes", False))
        pack = (getattr(args, "pack", None) or "").strip()
        if pack:
            body: dict = {
                "pack": pack,
                "yaml": "",
                "dry_run": dry,
                "confirm_removes": confirm_removes,
            }
            return _json_call_and_print("POST", "/api/v1/policy/import-pack", body=body)
        path = Path(args.file)
        text = path.read_text(encoding="utf-8")
        return _json_call_and_print(
            "POST",
            "/api/v1/policy/import-pack",
            body={"yaml": text, "dry_run": dry, "confirm_removes": confirm_removes},
        )
    print(f"error: unknown configure packs command: {args.packs_cmd}", file=sys.stderr)
    return 2


def cmd_configure_policy(args: argparse.Namespace) -> int:
    """PR28: configure policy import-pack --dry-run --confirm (alias of packs import)."""
    if args.policy_cmd == "import-pack":
        # Reuse packs import path
        ns = argparse.Namespace(
            packs_cmd="import",
            confirm=bool(getattr(args, "confirm", False)),
            dry_run=bool(getattr(args, "dry_run", False)),
            confirm_removes=bool(getattr(args, "confirm_removes", False)),
            pack=getattr(args, "pack", None) or "",
            file=getattr(args, "file", None) or "",
        )
        if not (ns.pack or ns.file):
            print(
                "error: configure policy import-pack requires --pack edu|bank|gov|*-hardened|lab-demo or --file",
                file=sys.stderr,
            )
            return 2
        return cmd_configure_packs(ns)
    if args.policy_cmd == "rego":
        # R28-D: preview by default; --apply --confirm attempts gated apply
        do_apply = bool(getattr(args, "apply", False))
        if not do_apply:
            body = {
                "subject": getattr(args, "subject", None) or "group",
                "subject_value": getattr(args, "subject_value", None) or "finance",
                "host": getattr(args, "host", None) or "salesforce.com",
                "method": getattr(args, "method", None) or "GET",
                "action": getattr(args, "action", None) or "allow",
                "path_prefix": getattr(args, "path_prefix", None) or "",
                "apply": False,
            }
            return _json_call_and_print("POST", "/api/v1/policy/rego/preview", body=body)
        _require_confirm(bool(getattr(args, "confirm", False)), "configure policy rego --apply")
        body = {
            "subject": getattr(args, "subject", None) or "group",
            "subject_value": getattr(args, "subject_value", None) or "finance",
            "host": getattr(args, "host", None) or "salesforce.com",
            "method": getattr(args, "method", None) or "GET",
            "action": getattr(args, "action", None) or "allow",
            "path_prefix": getattr(args, "path_prefix", None) or "",
            "apply": True,
            "confirm": True,
        }
        return _json_call_and_print("POST", "/api/v1/policy/rego/preview", body=body)
    print(f"error: unknown configure policy command: {args.policy_cmd}", file=sys.stderr)
    return 2


def cmd_configure_audit_bundle(args: argparse.Namespace) -> int:
    if args.audit_bundle_cmd == "create":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure audit-bundle create")
        return _json_call_and_print("POST", "/api/v1/audit/bundle", body={})
    print(f"error: unknown configure audit-bundle command: {args.audit_bundle_cmd}", file=sys.stderr)
    return 2


def cmd_configure_ztna(args: argparse.Namespace) -> int:
    if args.ztna_cmd == "mode":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure ztna mode")
        mode = (getattr(args, "mode", None) or "").strip().lower()
        if mode not in ("enforcing", "off"):
            print("error: mode must be enforcing|off", file=sys.stderr)
            return 2
        return _json_call_and_print("PUT", "/api/v1/ztna/mode", body={"mode": mode})
    if args.ztna_cmd in ("private-app", "enable"):
        # Alias: configure ztna private-app enable --confirm → mode enforcing
        _require_confirm(bool(getattr(args, "confirm", False)), "configure ztna private-app enable")
        return _json_call_and_print("PUT", "/api/v1/ztna/mode", body={"mode": "enforcing"})
    if args.ztna_cmd == "seed-demo":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure ztna seed-demo")
        return _json_call_and_print("POST", "/api/v1/ztna/apps/seed-demo")
    if args.ztna_cmd == "upsert":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure ztna upsert")
        body = {
            "app_id": args.app_id,
            "name": getattr(args, "name", None) or args.app_id,
            "from_url": args.from_url,
            "to_url": args.to_url,
            "allowed_domains": [
                d.strip() for d in (getattr(args, "allowed_domains", "") or "").split(",") if d.strip()
            ],
            "enabled": not bool(getattr(args, "disabled", False)),
        }
        return _json_call_and_print("POST", "/api/v1/ztna/apps", body=body)
    if args.ztna_cmd == "remove":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure ztna remove")
        return _json_call_and_print("DELETE", f"/api/v1/ztna/apps/{args.app_id}")
    if args.ztna_cmd == "event":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure ztna event")
        body = {
            "result": getattr(args, "result", None) or "grant",
            "app_id": getattr(args, "app_id", None) or None,
            "person": getattr(args, "person", None) or None,
            "device_id": getattr(args, "device_id", None) or None,
            "summary": getattr(args, "summary", None) or None,
        }
        body = {k: v for k, v in body.items() if v}
        return _json_call_and_print("POST", "/api/v1/ztna/events", body=body)
    print(f"error: unknown configure ztna command: {args.ztna_cmd}", file=sys.stderr)
    return 2


def cmd_show_rbi(_args: argparse.Namespace) -> int:
    return _json_call_and_print("GET", "/admin/rbi/status")


def cmd_show_audit(args: argparse.Namespace) -> int:
    if getattr(args, "verify", False):
        return _json_call_and_print("GET", "/admin/audit/verify")
    query: dict[str, Any] = {"limit": getattr(args, "limit", 20)}
    tenant_id = (getattr(args, "tenant_id", None) or "").strip()
    if tenant_id:
        query["tenant_id"] = tenant_id
    return _json_call_and_print("GET", "/admin/audit", query=query)


def _parse_env_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key = key.strip()
        if not key:
            continue
        out[key] = value.strip().strip('"').strip("'")
    return out


def _sku_overlay_payload(env_map: dict[str, str], *, env_file: str, apply: bool = False) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "sku": env_map.get("SWG_SKU", ""),
        "pack_type": env_map.get("SWG_PACK_TYPE", ""),
        "env_file": env_file,
        "apply": apply,
    }
    max_users = env_map.get("SWG_MAX_USERS", "")
    workers = env_map.get("GUNICORN_WORKERS", "")
    rbi_cap = env_map.get("RBI_MAX_SESSIONS", "")
    if max_users:
        try:
            payload["max_users"] = int(max_users)
        except ValueError:
            payload["max_users"] = max_users
    if workers:
        try:
            payload["gunicorn_workers"] = int(workers)
        except ValueError:
            payload["gunicorn_workers"] = workers
    if rbi_cap:
        try:
            payload["rbi_max_sessions"] = int(rbi_cap)
        except ValueError:
            payload["rbi_max_sessions"] = rbi_cap
    if env_map.get("COMPOSE_PROFILE"):
        payload["compose_profile"] = env_map["COMPOSE_PROFILE"]
    return payload


def _sidecar_sku_runtime() -> dict[str, Any] | None:
    """Read live sidecar env via docker inspect (readonly). Never recreate."""
    names = (
        "swg-project-sidecar-a-1",
        "swg-project-sidecar-b-1",
        "swg-project-sidecar-1",
        "swg-project-sidecar",
    )
    for name in names:
        try:
            proc = subprocess.run(
                ["docker", "inspect", "--format", "{{json .Config.Env}}", name],
                capture_output=True,
                text=True,
                timeout=8,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if proc.returncode != 0:
            continue
        try:
            env_list = json.loads((proc.stdout or "[]").strip() or "[]")
        except json.JSONDecodeError:
            continue
        picked: dict[str, str] = {}
        if isinstance(env_list, list):
            for item in env_list:
                if not isinstance(item, str) or "=" not in item:
                    continue
                key, value = item.split("=", 1)
                if key in _SKU_RUNTIME_KEYS:
                    picked[key] = value
        return {"container": name, "env": picked}
    return None


def _live_stack_from_names(names: set[str]) -> str:
    """HA appliance when sidecar-a is up; otherwise the single-profile sidecar name."""
    if "swg-project-sidecar-a-1" in names:
        return "appliance"
    return "single"


def _detect_live_stack() -> str:
    try:
        proc = subprocess.run(
            ["docker", "ps", "--format", "{{.Names}}"],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "single"
    names = {line.strip() for line in (proc.stdout or "").splitlines() if line.strip()}
    return _live_stack_from_names(names)


def cmd_show_sku(_args: argparse.Namespace) -> int:
    """Read-only SKU overlay + sidecar env. Never calls amastanctl --apply --confirm."""
    available: list[int] = []
    for n in VALID_SKUS:
        if (SKU_DIR / f"sku-{n}.env").is_file():
            available.append(n)

    active_present = SKU_ACTIVE_ENV.is_file()
    active_map = _parse_env_file(SKU_ACTIVE_ENV) if active_present else {}
    payload: dict[str, Any] = {
        "apply": False,
        "active_env_present": active_present,
        "active_env": str(SKU_ACTIVE_ENV) if active_present else "",
        "available_skus": available,
        "note": "read-only; use amastanctl apply-sku N --apply --confirm to change capacity",
    }
    if active_present:
        payload.update(_sku_overlay_payload(active_map, env_file=str(SKU_ACTIVE_ENV), apply=False))
    live_stack = _detect_live_stack()
    payload["live_stack"] = live_stack
    file_profile = str(payload.get("compose_profile") or "")
    if file_profile and file_profile != live_stack and live_stack == "appliance":
        payload["note"] = (
            "read-only; compose_profile is the SKU file definition and the live stack was left as HA. "
            "use amastanctl apply-sku N --apply --confirm to change capacity"
        )
    runtime = _sidecar_sku_runtime()
    if runtime:
        payload["runtime"] = runtime
    _json_dumps(payload)
    return 0


def cmd_configure_certs_leaf_rotate(args: argparse.Namespace) -> int:
    body: dict[str, Any] = {}
    cn = (getattr(args, "common_name", None) or "").strip()
    if cn:
        body["common_name"] = cn
    dns_raw = (getattr(args, "dns_sans", None) or "").strip()
    if dns_raw:
        body["dns_sans"] = [p.strip() for p in dns_raw.replace(";", ",").split(",") if p.strip()]
    ip_raw = (getattr(args, "ip_sans", None) or "").strip()
    if ip_raw:
        body["ip_sans"] = [p.strip() for p in ip_raw.replace(";", ",").split(",") if p.strip()]
    validity = getattr(args, "validity_days", None)
    if validity is not None:
        body["validity_days"] = int(validity)
    return _json_call_and_print(
        "POST",
        "/admin/certificates/leaf/rotate",
        body=body,
        timeout=120.0,
    )


def cmd_configure_certs_ca_start(args: argparse.Namespace) -> int:
    cn = (getattr(args, "common_name", None) or "").strip()
    if not cn:
        print("error: --common-name is required (guided CA rotate is never silent)", file=sys.stderr)
        return 2
    body: dict[str, Any] = {"common_name": cn}
    org = (getattr(args, "organization", None) or "").strip()
    if org:
        body["organization"] = org
    ou = (getattr(args, "organizational_unit", None) or "").strip()
    if ou:
        body["organizational_unit"] = ou
    country = (getattr(args, "country", None) or "").strip()
    if country:
        body["country"] = country
    if getattr(args, "validity_years", None) is not None:
        body["validity_years"] = int(args.validity_years)
    if getattr(args, "key_size", None) is not None:
        body["key_size"] = int(args.key_size)
    return _json_call_with_roles(
        "POST",
        "/admin/certificates/ca/rotate/start",
        body=body,
        roles="superadmin",
        timeout=120.0,
    )


def cmd_configure_certs_ca_confirm(args: argparse.Namespace) -> int:
    _require_confirm(args.confirm, "CA rotate confirm")
    return _json_call_with_roles(
        "POST",
        "/admin/certificates/ca/rotate/confirm",
        body={"confirm": True},
        roles="superadmin",
        timeout=120.0,
    )


def cmd_configure_certs_ca_abort(_args: argparse.Namespace) -> int:
    return _json_call_with_roles(
        "POST",
        "/admin/certificates/ca/rotate/abort",
        body={},
        roles="superadmin",
        timeout=60.0,
    )


def cmd_show_health(_args: argparse.Namespace) -> int:
    return _json_call_and_print("GET", "/health", auth=False)


def cmd_show_system_health(_args: argparse.Namespace) -> int:
    return _json_call_and_print("GET", "/api/dashboard/system-health")


def cmd_show_health_details(_args: argparse.Namespace) -> int:
    return _json_call_and_print("GET", "/api/dashboard/health-details")


def cmd_show_leader(_args: argparse.Namespace) -> int:
    try:
        token = _require_token()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    status, payload = _http_json("GET", "/api/dashboard/operations", token=token)
    if isinstance(payload, dict) and "background_leader" in payload:
        _json_dumps(payload["background_leader"])
    else:
        _json_dumps(payload)
    return _status_to_code(status)


def cmd_show_sessions(_args: argparse.Namespace) -> int:
    return _json_call_and_print("GET", "/admin/sessions")


def cmd_show_running_config(_args: argparse.Namespace) -> int:
    try:
        token = _require_token("superadmin")
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    status, payload = _http_json("GET", "/admin/export-config", token=token)
    _json_dumps(payload)
    return _status_to_code(status)


def cmd_show_blocklist(args: argparse.Namespace) -> int:
    return _json_call_and_print(
        "GET",
        "/admin/blocklist",
        query={"page": args.page, "page_size": args.page_size, "q": args.q},
    )


def cmd_show_whitelist(args: argparse.Namespace) -> int:
    return _json_call_and_print(
        "GET",
        "/admin/whitelist",
        query={"page": args.page, "page_size": args.page_size, "q": args.q},
    )


def cmd_show_appeals(args: argparse.Namespace) -> int:
    return _json_call_and_print(
        "GET",
        "/admin/appeals",
        query={"limit": args.limit, "status": args.status},
    )


def cmd_show_network_status(_args: argparse.Namespace) -> int:
    return _json_call_with_roles("GET", "/admin/network/status", roles="superadmin")


def cmd_show_network_interfaces(_args: argparse.Namespace) -> int:
    return _json_call_with_roles("GET", "/admin/network/interfaces", roles="superadmin")


def cmd_show_network_dns(_args: argparse.Namespace) -> int:
    """Upstream resolvers only. Blocklists → ``show dns``."""
    rc = _json_call_with_roles("GET", "/admin/network/dns", roles="admin")
    if rc == 0:
        print(
            "note: upstream resolvers only — Amastan DNS blocklists → show dns",
            file=sys.stderr,
        )
    return rc


def cmd_show_network_client_gateway(_args: argparse.Namespace) -> int:
    return _json_call_with_roles("GET", "/admin/network/client-gateway", roles="superadmin")


def cmd_show_network_isolation(_args: argparse.Namespace) -> int:
    return _json_call_with_roles("GET", "/admin/network/isolation", roles="superadmin")


def cmd_show_resources_logs(_args: argparse.Namespace) -> int:
    return _json_call_and_print("GET", "/api/logs/loki/stats")


def cmd_logs_query(args: argparse.Namespace) -> int:
    return _json_call_and_print(
        "GET",
        "/api/logs/query",
        query={
            "service": args.service,
            "search": args.search,
            "minutes": args.minutes,
            "limit": args.limit,
            "direction": args.direction,
            "cursor": args.cursor,
        },
    )


def cmd_logs_services(_args: argparse.Namespace) -> int:
    return _json_call_and_print("GET", "/api/logs/services")


def cmd_logs_export(args: argparse.Namespace) -> int:
    try:
        token = _require_token()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    status, payload = _http_download(
        "GET",
        "/api/logs/export",
        output_path=args.output,
        token=token,
        query={
            "service": args.service,
            "search": args.search,
            "minutes": args.minutes,
            "direction": args.direction,
        },
        default_filename=f"logs-{args.service}.csv",
    )
    _json_dumps(payload)
    return _status_to_code(status)


def cmd_logs_purge(args: argparse.Namespace) -> int:
    _require_confirm(args.confirm, "logs purge")
    return _json_call_and_print("POST", "/api/logs/loki/purge", body={"hours": args.hours})


def cmd_logs_delete(args: argparse.Namespace) -> int:
    _require_confirm(args.confirm, "logs delete")
    try:
        token = _require_token("superadmin")
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    status, payload = _http_json(
        "POST",
        "/api/logs/delete",
        body={
            "service": args.service,
            "start_time": args.start_time,
            "end_time": args.end_time,
        },
        token=token,
    )
    _json_dumps(payload)
    return _status_to_code(status)


def cmd_backup_create(_args: argparse.Namespace) -> int:
    return _json_call_and_print("POST", "/api/backup/create")


def cmd_backup_list(_args: argparse.Namespace) -> int:
    return _json_call_and_print("GET", "/api/backups")


def cmd_backup_restore(args: argparse.Namespace) -> int:
    _require_confirm(args.confirm, "backup restore")
    return _json_call_and_print(
        "POST",
        "/api/backup/restore",
        body={"filename": args.filename, "confirm": True},
    )


def cmd_backup_download(args: argparse.Namespace) -> int:
    token = _admin_jwt("superadmin")
    if not token:
        print("error: could not mint superadmin JWT", file=sys.stderr)
        return 2
    path = f"/api/backup/download/{urllib.parse.quote(args.filename, safe='')}"
    out = Path(args.output) if args.output else Path(args.filename)
    status, payload = _http_download("GET", path, output_path=str(out), token=token)
    if status != 200:
        _json_dumps(payload)
        return 1
    _json_dumps(payload)
    return 0


def cmd_configure_blocklist(args: argparse.Namespace) -> int:
    path = "/admin/blocklist/add" if args.blocklist_cmd == "add" else "/admin/blocklist/remove"
    return _json_call_and_print("POST", path, body={"domain": args.domain})


def cmd_configure_whitelist(args: argparse.Namespace) -> int:
    path = "/admin/whitelist/add" if args.whitelist_cmd == "add" else "/admin/whitelist/remove"
    return _json_call_and_print("POST", path, body={"domain": args.domain})


def cmd_configure_network(args: argparse.Namespace) -> int:
    action = args.network_cmd
    if action == "internet-check":
        path = "/admin/network/internet-check"
        sub = args.internet_check_cmd
        if sub == "set":
            body = {"tcp_targets": list(args.targets), "dns_name": args.dns_name}
            return _json_call_with_roles("PUT", path, body=body, roles="superadmin")
        if sub == "test":
            test_body: dict[str, Any] = {}
            if args.targets:
                test_body["tcp_targets"] = list(args.targets)
            if args.dns_name:
                test_body["dns_name"] = args.dns_name
            try:
                token = _require_token("superadmin")
            except RuntimeError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            status, payload = _http_json("POST", f"{path}/test", body=test_body, token=token)
            _json_dumps(payload)
            detail = payload.get("detail") if isinstance(payload, dict) else None
            if not 200 <= status < 300 and isinstance(detail, dict) and detail.get("message"):
                print(f"error: {detail['message']}", file=sys.stderr)  # e.g. too many tests, in plain words
            return _status_to_code(status)
        return _json_call_with_roles("DELETE", path, roles="superadmin")
    if action == "dns":
        # C-04: the gateways' resolvers are set on the host, not through the API (read-only there).
        print(
            "error: the gateways' DNS resolvers are not set through the API. Set "
            "SWG_PROXY_DNS_RESOLVERS (IPv4, comma-separated) in /opt/amastan/.env on the appliance, "
            "then restart amastan-stack. 'show network dns' shows the resolvers in force.",
            file=sys.stderr,
        )
        return 2
    if action == "desired":
        src = getattr(args, "file", "") or ""
        try:
            raw = Path(src).read_text(encoding="utf-8") if src else sys.stdin.read()
            body = json.loads(raw)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: invalid desired JSON: {exc}", file=sys.stderr)
            return 2
        if not isinstance(body, dict):
            print("error: desired document must be a JSON object", file=sys.stderr)
            return 2
        rc = _json_call_with_roles("PUT", "/admin/network/desired", body=body, roles="superadmin")
        if rc == 0:
            print("Reminder: run `configure network apply` then `configure network confirm`.")
        return rc
    if action == "isolation":
        mode = getattr(args, "mode", "") or ""
        try:
            token = _require_token("superadmin")
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        status, current = _http_json("GET", "/admin/network/desired", token=token)
        if status == 404:
            print("error: set network desired first (configure network desired)", file=sys.stderr)
            return 1
        if status >= 400 or not isinstance(current, dict):
            _json_dumps(current)
            return _status_to_code(status)
        current["plane_isolation"] = mode
        current["schema_version"] = 2
        rc = _json_call_with_roles("PUT", "/admin/network/desired", body=current, roles="superadmin")
        if rc == 0:
            print("Reminder: run `configure network apply` then `configure network confirm`.")
        return rc
    rc = _json_call_with_roles("POST", f"/admin/network/{action}", roles="superadmin")
    if action == "apply" and rc == 0:
        print("Reminder: run `configure network confirm` within the trial window, or rollback.")
    return rc


def cmd_configure_appeal(args: argparse.Namespace) -> int:
    path = "/admin/appeals/approve" if args.appeal_cmd == "approve" else "/admin/appeals/deny"
    return _json_call_and_print("POST", path, body={"appeal_id": args.appeal_id})


def cmd_configure_dns(args: argparse.Namespace) -> int:
    """Blocky Amastan denylist + R27-B operator mode (require --confirm)."""
    action = args.dns_cmd
    if action == "mode":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure dns mode")
        mode = (getattr(args, "mode", None) or "").strip().lower()
        if mode not in ("enforcing", "off"):
            print("error: mode must be enforcing|off", file=sys.stderr)
            return 2
        return _json_call_and_print(
            "PUT",
            "/api/v1/admin/dns/mode",
            body={"mode": mode},
        )
    if action == "block":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure dns block")
        return _json_call_and_print(
            "POST",
            "/api/v1/admin/dns/block",
            body={"domain": args.domain, "list": "amastan"},
        )
    if action == "unblock":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure dns unblock")
        return _json_call_and_print(
            "DELETE",
            "/api/v1/admin/dns/block",
            query={"domain": args.domain, "list": "amastan"},
        )
    print(f"error: unknown configure dns command: {action}", file=sys.stderr)
    return 2


def cmd_configure_intel(args: argparse.Namespace) -> int:
    """Threat intel refresh (require --confirm)."""
    if args.intel_cmd == "refresh":
        _require_confirm(bool(getattr(args, "confirm", False)), "configure intel refresh")
        query: dict[str, Any] = {}
        if getattr(args, "airgap", False):
            query["airgap"] = "true"
        # Online feed pull can exceed 30s; air-gap + attacker seed is usually fast.
        return _json_call_and_print(
            "POST", "/api/v1/intel/refresh", query=query or None, timeout=120.0
        )
    print(f"error: unknown configure intel command: {args.intel_cmd}", file=sys.stderr)
    return 2


def cmd_configure_client_gateway(args: argparse.Namespace) -> int:
    bypass = [x.strip() for x in (args.bypass_list or "").split(",") if x.strip()]
    body: dict[str, Any] = {
        "gateway_host": args.host.strip(),
        "http_port": int(args.http_port),
        "https_port": int(args.https_port),
        "bypass_list": bypass or ["localhost", "127.0.0.1", "*.local"],
    }
    upstream_host = (args.upstream_host or "").strip()
    if upstream_host:
        body["upstream_parent_proxy_host"] = upstream_host
        body["upstream_parent_proxy_port"] = int(args.upstream_port or 8080)
    else:
        body["upstream_parent_proxy_host"] = None
        body["upstream_parent_proxy_port"] = None
    plane = (getattr(args, "control_plane_url", None) or "").strip()
    body["control_plane_url"] = plane or ""
    return _json_call_with_roles(
        "PUT",
        "/admin/network/client-gateway",
        body=body,
        roles="superadmin",
    )


def _poll_policy_job(token: str, path: str) -> tuple[int, Any]:
    return _http_json("GET", path, token=token)


def cmd_policy_whitelist_download(args: argparse.Namespace) -> int:
    try:
        token = _require_token()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    status, payload = _http_download(
        "GET",
        "/admin/whitelist/export",
        output_path=args.output,
        token=token,
        default_filename="whitelist.txt",
    )
    _json_dumps(payload)
    return _status_to_code(status)


def cmd_policy_blocklist_download(args: argparse.Namespace) -> int:
    try:
        token = _require_token()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    status, payload = _http_download(
        "GET",
        "/admin/blocklist/export",
        output_path=args.output,
        token=token,
        default_filename="blocklist.txt",
    )
    _json_dumps(payload)
    return _status_to_code(status)


def cmd_policy_tranco_download(args: argparse.Namespace) -> int:
    try:
        token = _require_token()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    status, payload = _http_download(
        "GET",
        "/admin/whitelist/tranco/download",
        output_path=args.output,
        token=token,
        default_filename="tranco-top-1m.csv",
    )
    _json_dumps(payload)
    return _status_to_code(status)


def cmd_policy_whitelist_tranco_refresh(args: argparse.Namespace) -> int:
    try:
        token = _require_token()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    status, payload = _http_json("POST", "/admin/whitelist/tranco/refresh", token=token)
    _json_dumps(payload)
    if status < 200 or status >= 300:
        return _status_to_code(status)
    if not args.wait:
        return 0

    job_id = payload.get("job_id") if isinstance(payload, dict) else ""
    if not job_id:
        print("error: missing job_id in response", file=sys.stderr)
        return 1

    p_status, p_payload = _poll_job(
        lambda: _poll_policy_job(token, f"/admin/whitelist/jobs/{job_id}"),
    )
    _json_dumps(p_payload)
    if isinstance(p_payload, dict):
        state = str(p_payload.get("status") or "").lower()
        if state in {"done", "completed", "success"}:
            return 0
    return _status_to_code(p_status)


def _policy_upload_common(args: argparse.Namespace, *, kind: str) -> int:
    try:
        token = _require_token()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    status, payload = _http_multipart_upload(
        "POST",
        f"/admin/{kind}/upload",
        file_path=args.file,
        token=token,
        query={"replace": "true" if args.replace else "false"},
    )
    _json_dumps(payload)
    if status < 200 or status >= 300:
        return _status_to_code(status)
    if not args.wait:
        return 0

    job_id = payload.get("job_id") if isinstance(payload, dict) else ""
    if not job_id:
        print("error: missing job_id in upload response", file=sys.stderr)
        return 1

    p_status, p_payload = _poll_job(
        lambda: _poll_policy_job(token, f"/admin/{kind}/jobs/{job_id}"),
    )
    _json_dumps(p_payload)
    if isinstance(p_payload, dict):
        state = str(p_payload.get("status") or "").lower()
        if state in {"done", "completed", "success"}:
            return 0
    return _status_to_code(p_status)


def cmd_policy_whitelist_upload(args: argparse.Namespace) -> int:
    return _policy_upload_common(args, kind="whitelist")


def cmd_policy_blocklist_upload(args: argparse.Namespace) -> int:
    return _policy_upload_common(args, kind="blocklist")


def _policy_refresh_job_common(
    args: argparse.Namespace,
    *,
    post_path: str,
    poll_path_template: str,
) -> int:
    try:
        token = _require_token()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    status, payload = _http_json("POST", post_path, token=token)
    _json_dumps(payload)
    if status < 200 or status >= 300:
        return _status_to_code(status)
    if not args.wait:
        return 0

    job_id = payload.get("job_id") if isinstance(payload, dict) else ""
    if not job_id:
        print("error: missing job_id in response", file=sys.stderr)
        return 1

    p_status, p_payload = _poll_job(
        lambda: _poll_policy_job(token, poll_path_template.format(job_id=job_id)),
    )
    _json_dumps(p_payload)
    if isinstance(p_payload, dict):
        state = str(p_payload.get("status") or "").lower()
        if state in {"done", "completed", "success"}:
            return 0
    return _status_to_code(p_status)


def cmd_policy_blocklist_feed_refresh(args: argparse.Namespace) -> int:
    return _policy_refresh_job_common(
        args,
        post_path="/admin/blocklist/feed/refresh",
        poll_path_template="/admin/blocklist/feed/jobs/{job_id}",
    )


def cmd_policy_blocklist_tranco_refresh(args: argparse.Namespace) -> int:
    return _policy_refresh_job_common(
        args,
        post_path="/admin/blocklist/tranco/refresh",
        poll_path_template="/admin/blocklist/tranco/jobs/{job_id}",
    )


def _script_execution_status(token: str, task_id: str) -> tuple[int, Any]:
    status, payload = _http_json(
        "GET",
        "/admin/scripts/executions",
        token=token,
        query={"limit": 200},
    )
    if status < 200 or status >= 300:
        return status, payload
    rows = payload.get("executions") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        return 200, {"status": "queued", "task_id": task_id, "message": "waiting for executions list"}
    for row in rows:
        if isinstance(row, dict) and str(row.get("task_id")) == str(task_id):
            return 200, row
    return 200, {"status": "queued", "task_id": task_id, "message": "waiting for execution row"}


def _models_fetch_common(script_name: str, wait: bool) -> int:
    try:
        token = _require_token()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    status, payload = _http_json(
        "POST",
        f"/admin/scripts/{script_name}/run",
        token=token,
        body={"args": []},
    )
    _json_dumps(payload)
    if status < 200 or status >= 300:
        return _status_to_code(status)
    if not wait:
        return 0

    task_id = payload.get("task_id") if isinstance(payload, dict) else ""
    if not task_id:
        print("error: missing task_id in script runner response", file=sys.stderr)
        return 1

    p_status, p_payload = _poll_job(
        lambda: _script_execution_status(token, str(task_id)),
        done_states=("completed", "done", "success"),
        error_states=("failed", "error", "timeout"),
    )
    _json_dumps(p_payload)
    if isinstance(p_payload, dict):
        state = str(p_payload.get("status") or "").lower()
        exit_code = p_payload.get("exit_code")
        if state in {"completed", "done", "success"} and (exit_code in (None, 0)):
            return 0
    return _status_to_code(p_status)


def cmd_models_fetch_heavy(args: argparse.Namespace) -> int:
    return _models_fetch_common("download_deberta", wait=args.wait)


def cmd_models_fetch_edge(args: argparse.Namespace) -> int:
    return _models_fetch_common("retrain_edge", wait=args.wait)


def cmd_models_show_status(_args: argparse.Namespace) -> int:
    try:
        token = _require_token("superadmin")
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    status, payload = _http_json("GET", "/admin/models/status", token=token)
    _json_dumps(payload)
    return _status_to_code(status)


def cmd_models_download(args: argparse.Namespace) -> int:
    try:
        token = _require_token("admin")
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    default_name = f"{args.model}-model-files.tar.gz"
    status, payload = _http_download(
        "GET",
        f"/admin/models/{args.model}/export",
        output_path=args.output,
        token=token,
        default_filename=default_name,
        timeout=float(os.getenv("SWG_MODEL_DOWNLOAD_TIMEOUT", "3600")),
    )
    _json_dumps(payload)
    return _status_to_code(status)


def cmd_models_upload(args: argparse.Namespace) -> int:
    _require_confirm(args.confirm, f"models upload {args.model}")
    try:
        token = _require_token("superadmin")
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    status, payload = _http_multipart_upload(
        "POST",
        f"/admin/models/{args.model}/import",
        file_path=args.file,
        token=token,
        query={"confirm": "true"},
    )
    _json_dumps(payload)
    return _status_to_code(status)


def cmd_models_reload(args: argparse.Namespace) -> int:
    try:
        token = _require_token("superadmin")
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    status, payload = _http_json("POST", f"/admin/models/{args.model}/reload", token=token)
    _json_dumps(payload)
    return _status_to_code(status)


def cmd_license_rotate_keys(_args: argparse.Namespace) -> int:
    """Regenerate Ed25519 vendor keypair and flush stale license registration state."""
    LICENSE_DIR.mkdir(parents=True, exist_ok=True)
    backup = LICENSE_DIR / "backup"
    backup.mkdir(exist_ok=True)
    ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())

    for src in (LICENSE_PRIV, LICENSE_PUB):
        if src.is_file():
            shutil.copy2(src, backup / f"{src.name}.{ts}.bak")

    gen = subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(LICENSE_PRIV)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if gen.returncode != 0:
        print(f"error: openssl genpkey failed: {(gen.stderr or gen.stdout).strip()}", file=sys.stderr)
        return 1
    pub = subprocess.run(
        ["openssl", "pkey", "-in", str(LICENSE_PRIV), "-pubout", "-out", str(LICENSE_PUB)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if pub.returncode != 0:
        print(f"error: openssl pkey -pubout failed: {(pub.stderr or pub.stdout).strip()}", file=sys.stderr)
        return 1

    os.chmod(LICENSE_PRIV, 0o600)
    print(f"Regenerated keypair -> {LICENSE_PRIV.name}, {LICENSE_PUB.name}")
    print(f"Backup path: {backup}")

    flushed = 0
    for pattern in (
        "swg:license:active:*",
        "swg:license:*:meta:*",
    ):
        try:
            n = _redis_scan_delete(pattern)
            flushed += n
            print(f"Redis DEL pattern={pattern!r} keys={n}")
        except Exception as exc:  # noqa: BLE001
            print(f"warning: Redis flush skipped ({pattern}): {exc}", file=sys.stderr)

    try:
        from sidecar.app.licensing.store import _invalidate_cache

        _invalidate_cache()
        print("Invalidated in-process licensing cache")
    except Exception as exc:  # noqa: BLE001
        print(f"warning: could not invalidate in-process cache: {exc}", file=sys.stderr)

    print(f"Total Redis keys flushed: {flushed}")
    return 0


def _licence_time(seconds: int) -> str:
    """Same plain words as the sidecar notice: ``95 s``, ``20 min``, ``6 h``, ``3 days``."""
    s = max(0, int(seconds))
    if s < 120:
        return f"{s} s"
    if s < 2 * 3600:
        return f"{round(s / 60)} min"
    if s < 2 * 86400:
        return f"{round(s / 3600)} h"
    return f"{round(s / 86400)} days"


def cmd_license_clock_reset(args: argparse.Namespace) -> int:
    """W6F LABA-12: POST /admin/license/clock/reset (superadmin; the sidecar writes Admin changes first).

    Shows the licence time it gives back; without --confirm it changes nothing.
    """
    reason = (getattr(args, "reason", "") or "").strip()
    if len(reason) < 8:
        print("error: --reason needs at least 8 characters (it is kept in Admin changes)", file=sys.stderr)
        return 2
    try:
        token = _require_token("superadmin")
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    status, clock = _http_json("GET", "/admin/license/clock", token=token)
    if status >= 400 or not isinstance(clock, dict):
        _json_dumps(clock)
        return _status_to_code(status)
    given_back = _licence_time(int(clock.get("behind_seconds") or 0))
    print(f"Licence time this gives back: {given_back} (the appliance clock is that far behind the licence clock).")
    if not getattr(args, "confirm", False):
        print(
            "Nothing was reset. Only reset when time sync corrected a clock that had run ahead, not when someone "
            "set the clock back. Re-run with --confirm; the reset and the reason are kept in Admin changes.",
            file=sys.stderr,
        )
        return 2
    return _json_call_with_roles(
        "POST", "/admin/license/clock/reset", body={"reason": reason, **_cli_origin()}, roles="superadmin"
    )


def _cli_origin() -> dict[str, str]:
    """Round 3: who ran the CLI on the appliance, for the audit row next to swg-admin-cli: SUDO_USER,
    else USER, and the client address of SSH_CONNECTION when set (the sidecar keeps only well-formed
    values)."""
    out = {"via": "cli"}
    user = (os.environ.get("SUDO_USER") or os.environ.get("USER") or "").strip()
    if user:
        out["os_user"] = user[:64]
    ssh = (os.environ.get("SSH_CONNECTION") or "").split()
    if ssh:
        out["ssh_client"] = ssh[0][:64]
    return out


def cmd_cache_flush_tenant(args: argparse.Namespace) -> int:
    """Drop cached policy lookups and category mappings for one tenant."""
    tenant_id = (args.tenant_id or "").strip()
    if not tenant_id:
        print("error: tenant_id required", file=sys.stderr)
        return 2

    patterns = [
        f"tenant:{tenant_id}:*",
        f"swg:license:*:tenant:{tenant_id}:*",
        f"swg:dlp:custom_rules:{tenant_id}",
        f"*tenant:{tenant_id}:cache:*",
    ]
    total = 0
    for pattern in patterns:
        try:
            n = _redis_scan_delete(pattern)
            total += n
            print(f"pattern={pattern!r} deleted={n}")
        except Exception as exc:  # noqa: BLE001
            print(f"pattern={pattern!r} error={exc}", file=sys.stderr)

    gen_key = f"tenant:{tenant_id}:swg:policy_generation"
    code, _out = _redis_cli("INCR", gen_key)
    if code == 0:
        print(f"Bumped policy generation key: {gen_key}")

    print(f"Flushed {total} Redis keys for tenant={tenant_id!r}")
    return 0


def _timed_match(compiled: re.Pattern[str], sample: str, budget_ms: float) -> tuple[bool, float]:
    t0 = time.perf_counter()
    compiled.search(sample)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return elapsed_ms <= budget_ms, elapsed_ms


def cmd_rules_compile_check(args: argparse.Namespace) -> int:
    """Compile regex and evaluate ReDoS risk against sliding-window scanner semantics."""
    pattern = args.regex_pattern
    budget_ms = float(args.timeout_ms)

    print(f"Pattern: {pattern!r}")
    print(f"Timeout budget: {budget_ms:.0f} ms")

    try:
        from sidecar.app.dlp.custom_rules import validate_regex_pattern

        compiled = validate_regex_pattern(pattern)
    except Exception:
        try:
            compiled = re.compile(pattern, re.MULTILINE)
        except re.error as exc:
            print(f"COMPILE FAIL: {exc}")
            return 1

    print("re.compile() succeeded")
    if _REDOS_SUSPICIOUS.search(pattern):
        print("WARNING: structural ReDoS indicators detected")

    ok, elapsed = _timed_match(compiled, _REDOS_CANARY, budget_ms)
    if ok:
        print(f"Canary match completed in {elapsed:.3f} ms (within {budget_ms:.0f} ms budget)")
    else:
        print(f"ReDoS RISK: canary match took {elapsed:.3f} ms (> {budget_ms:.0f} ms budget)")
        return 1

    window_sample = ("X" * 4096 + "4111111111111111" + "Y" * 4096)[:8192]
    ok2, elapsed2 = _timed_match(compiled, window_sample, budget_ms * 4)
    print(f"8KiB sliding-window sample: {elapsed2:.3f} ms -> {'PASS' if ok2 else 'FAIL'}")
    if not ok2:
        print("ReDoS RISK on sliding-window payload size")
        return 1

    print("Rule is safe to register")
    return 0


def _verify_shell_gate_password() -> bool:
    if os.getenv("SWG_CLI_ALLOW_SHELL", "").strip() == "1":
        print("SWG_CLI_ALLOW_SHELL=1 bypass enabled.")
        return True

    password = getpass.getpass("Password: ")
    gate_path = Path("/etc/swg/shell-gate")
    if gate_path.is_file():
        stored = gate_path.read_text(encoding="utf-8", errors="replace").strip().splitlines()
        hash_line = stored[0].strip() if stored else ""
        if hash_line:
            if crypt is None:
                print("error: crypt module unavailable for /etc/swg/shell-gate verification", file=sys.stderr)
                return False
            computed = crypt.crypt(password, hash_line)
            if computed and hmac.compare_digest(computed, hash_line):
                return True
            return False

    env_password = os.getenv("SWG_SHELL_PASSWORD")
    if env_password is not None:
        return hmac.compare_digest(password, env_password)

    print(
        "error: shell gate not configured (set /etc/swg/shell-gate or SWG_SHELL_PASSWORD, "
        "or SWG_CLI_ALLOW_SHELL=1 for lab bypass).",
        file=sys.stderr,
    )
    return False


def cmd_swg_shell(_args: argparse.Namespace) -> int:
    roles = _roles_set_from_csv(JWT_ROLES)
    if "superadmin" not in roles:
        print("error: swg-shell requires superadmin role in --roles", file=sys.stderr)
        return 1

    print("System shell requires authentication.")
    if not _verify_shell_gate_password():
        print("Authentication failed.", file=sys.stderr)
        return 1

    rcfile = "/etc/swg/swg-system-shell.rc"
    env = dict(os.environ)
    env["SWG_SYSTEM_SHELL"] = "1"
    env.setdefault("PS1", "swg-staging$ ")

    print("Entering appliance system shell. Type 'swg-cli' to return.")
    try:
        return subprocess.call(["/bin/bash", "--rcfile", rcfile, "-i"], env=env)
    except Exception as exc:  # noqa: BLE001
        print(f"error: failed to launch shell: {exc}", file=sys.stderr)
        return 1


_OWN_MONITORING_ROUTE = "/admin/monitoring/own"


def _print_own_monitoring(payload: dict[str, Any]) -> None:
    """W9-6: the switch state in plain words (the sidecar's answer, nothing invented here)."""
    on = bool(payload.get("on"))
    print(f"Use my monitoring: {'on' if on else 'off'}")
    if payload.get("updated_by") or payload.get("updated_at"):
        print(f"  changed by {payload.get('updated_by') or 'unknown'} at {payload.get('updated_at') or 'unknown'}")
    stops = [str(s) for s in payload.get("stops") or []]
    if payload.get("nothing_to_stop") or not stops:
        print("  Nothing to switch off on this edition.")
    elif not on:
        print("  When on, it stops: " + ", ".join(stops))
    for key, label in (("stopped", "Stopped"), ("started", "Started")):
        names = [str(s) for s in payload.get(key) or []]
        if names:
            print(f"  {label}: " + ", ".join(names))
    note = str(payload.get("note") or "")
    if note:
        print(f"  {note}")


def cmd_monitoring_own(args: argparse.Namespace) -> int:
    """``monitoring own on|off|status``: the sidecar audits the change and the host agent applies it.
    Sends ``{"on": bool}`` only; never names a service and runs nothing on this host."""
    try:
        token = _require_token("superadmin")
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.own_cmd == "status":
        status, payload = _http_json("GET", _OWN_MONITORING_ROUTE, token=token)
    else:
        status, payload = _http_json(
            "PUT", _OWN_MONITORING_ROUTE, {"on": args.own_cmd == "on"}, token=token, timeout=180.0
        )
    if not (200 <= status < 300) or not isinstance(payload, dict):
        detail = payload.get("detail") if isinstance(payload, dict) else payload
        print(f"error: {detail or 'no answer from the sidecar'} (HTTP {status})", file=sys.stderr)
        return 1 if status else 2
    _print_own_monitoring(payload)
    return 0


def _add_show_logs_parsers(parent: argparse.ArgumentParser) -> None:
    sub = parent.add_subparsers(dest="show_logs_cmd", required=True)
    q = sub.add_parser("query", help="GET /api/logs/query")
    q.add_argument("--service", required=True, help="container/service name")
    q.add_argument("--search", default="", help="optional search substring")
    q.add_argument("--minutes", type=int, default=15)
    q.add_argument("--limit", type=int, default=200)
    q.add_argument("--direction", default="backward", choices=("forward", "backward"))
    q.add_argument("--cursor", default="", help="pagination cursor")
    sub.add_parser("services", help="GET /api/logs/services")


def _add_top_logs_parsers(parent: argparse.ArgumentParser) -> None:
    sub = parent.add_subparsers(dest="logs_cmd", required=True)

    q = sub.add_parser("query", help="GET /api/logs/query")
    q.add_argument("--service", required=True, help="container/service name")
    q.add_argument("--search", default="", help="optional search substring")
    q.add_argument("--minutes", type=int, default=15)
    q.add_argument("--limit", type=int, default=200)
    q.add_argument("--direction", default="backward", choices=("forward", "backward"))
    q.add_argument("--cursor", default="", help="pagination cursor")

    sub.add_parser("services", help="GET /api/logs/services")

    exp = sub.add_parser("export", help="GET /api/logs/export")
    exp.add_argument("service", help="container/service name")
    exp.add_argument("--search", default="", help="optional search substring")
    exp.add_argument("--minutes", type=int, default=15)
    exp.add_argument("--direction", default="backward", choices=("forward", "backward"))
    exp.add_argument("--output", default="", help="output file path")

    purge = sub.add_parser("purge", help="POST /api/logs/loki/purge (destructive)")
    purge.add_argument("--hours", type=int, default=24)
    purge.add_argument("--confirm", action="store_true", help="required safety confirmation")

    delete = sub.add_parser("delete", help="POST /api/logs/delete (destructive)")
    delete.add_argument("service", help="container/service name")
    delete.add_argument("--from", dest="start_time", required=True, help="ISO8601 start time")
    delete.add_argument("--to", dest="end_time", required=True, help="ISO8601 end time")
    delete.add_argument("--confirm", action="store_true", help="required safety confirmation")


def build_parser(interactive: bool = False) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="swg-admin",
        description="SWG enterprise operator command utility",
    )
    parser.add_argument(
        "--redis-container",
        default=REDIS_CONTAINER,
        help=f"Docker Redis container name (default: {REDIS_CONTAINER})",
    )
    parser.add_argument(
        "--base-url",
        default=SIDECAR_BASE,
        help=f"Sidecar admin URL (default: {SIDECAR_BASE})",
    )
    parser.add_argument(
        "--roles",
        default=JWT_ROLES,
        help="Comma-separated JWT roles for _admin_jwt()",
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=JOB_POLL_INTERVAL,
        help=f"Job poll interval seconds (default: {JOB_POLL_INTERVAL})",
    )
    parser.add_argument(
        "--poll-timeout",
        type=float,
        default=JOB_POLL_TIMEOUT,
        help=f"Job poll timeout seconds (default: {JOB_POLL_TIMEOUT})",
    )
    parser.add_argument(
        "-i",
        "--interactive",
        action="store_true",
        help="Interactive REPL mode",
    )
    parser.add_argument(
        "--ssh-session",
        action="store_true",
        help="Set by SSH forced command (enter interactive REPL)",
    )

    sub = parser.add_subparsers(dest="command", required=not interactive)

    p_show = sub.add_parser("show", help="Read-only sidecar status")
    show_sub = p_show.add_subparsers(dest="show_cmd", required=True)
    show_sub.add_parser("health", help="GET /health JSON")
    show_sub.add_parser("certs", help="GET /admin/certificates/status")
    show_notifications = show_sub.add_parser("notifications", help="GET /admin/notifications")
    show_notifications.add_argument(
        "--policy",
        action="store_true",
        help="GET /admin/notifications/policy (sidecar channel routing)",
    )
    show_sub.add_parser("license", help="GET /admin/license/status")
    show_sub.add_parser("ssh", help="GET /admin/preferences/ssh (passwords never printed)")
    show_sub.add_parser("admin-ui", help="GET /admin/preferences/admin-ui (scheme + cert readiness)")
    show_endpoints = show_sub.add_parser("endpoints", help="GET /admin/endpoints")
    show_endpoints.add_argument("--skip", type=int, default=0)
    show_endpoints.add_argument("--limit", type=int, default=100)
    show_endpoints.add_argument(
        "--status",
        choices=("live", "archive", "all"),
        default="all",
        help="Registry filter (default all so CLI dumps stay complete)",
    )
    p_show_dlp = show_sub.add_parser(
        "dlp",
        help="Sensitive-data DLP (malware → show scan; incidents → show cases)",
    )
    show_dlp_sub = p_show_dlp.add_subparsers(dest="show_dlp_cmd", required=True)
    show_dlp_sub.add_parser("policy", help="GET /api/v1/admin/dlp/policy")
    show_dlp_sub.add_parser("fingerprints", help="GET /api/v1/admin/dlp/fingerprints")
    show_dlp_sub.add_parser("exceptions", help="GET /api/v1/admin/dlp/exceptions")
    show_dlp_queue = show_dlp_sub.add_parser(
        "queue",
        help="GET /api/v1/admin/dlp/queue (PR20 to-do list; status subcommand available)",
    )
    show_dlp_queue.add_argument(
        "queue_args",
        nargs="*",
        help="optional: status → GET /api/v1/admin/dlp/queue/status",
    )
    show_dlp_queue.add_argument("--limit", type=int, default=50)

    p_show_scan = show_sub.add_parser(
        "scan",
        help="ClamAV / file scanning status (≠ DLP)",
    )
    show_scan_sub = p_show_scan.add_subparsers(dest="show_scan_cmd", required=True)
    show_scan_sub.add_parser("status", help="GET /api/v1/admin/scan/status")

    p_show_dns = show_sub.add_parser(
        "dns",
        help="Blocky Amastan denylist (≠ show network dns resolvers)",
    )
    show_dns_sub = p_show_dns.add_subparsers(dest="show_dns_cmd", required=True)
    show_dns_sub.add_parser("status", help="GET /api/v1/admin/dns/status")
    show_dns_sub.add_parser("blocks", help="GET /api/v1/admin/dns/blocks")

    p_show_intel = show_sub.add_parser("intel", help="Threat intel sync status")
    show_intel_sub = p_show_intel.add_subparsers(dest="show_intel_cmd", required=True)
    p_intel_st = show_intel_sub.add_parser("status", help="GET /api/v1/intel/status")
    p_intel_st.add_argument(
        "--freshness",
        action="store_true",
        help="R28-B: operator hint — response includes freshness.feeds",
    )
    show_intel_sub.add_parser(
        "feeds",
        help="R28-B alias of status (freshness feeds in payload)",
    )

    show_phish = show_sub.add_parser(
        "phish",
        help=(
            "Trap-page warn status/patterns — local intel + attacker feeds; "
            "not Safe Browsing; not every risky browse"
        ),
    )
    show_phish.add_argument(
        "phish_args",
        nargs="*",
        default=[],
        help="optional: patterns (list local patterns + hit counts)",
    )

    show_shadow = show_sub.add_parser(
        "shadow-it",
        help="Shadow IT polish status/ledger/accepts (PR17c; Licensed; not full SaaS API CASB)",
    )
    show_shadow_sub = show_shadow.add_subparsers(dest="show_shadow_it_cmd", required=True)
    show_shadow_sub.add_parser("status", help="GET /admin/shadow-it/status")
    show_shadow_sub.add_parser("ledger", help="GET /admin/shadow-it/ledger")
    show_shadow_sub.add_parser("accepts", help="GET /admin/shadow-it/accepts")

    show_cases = show_sub.add_parser(
        "cases",
        help=(
            "One Story investigation cases (person/PC/site/file + "
            "one_screen.sources with populated|empty|not_configured). Read-only. "
            "Gateway event correlation by trace_id — not EDR, not SIEM, not CRM. "
            "Does not replace EDR or SIEM; not a complete SOC. "
            "Malware → show scan; DLP → show dlp"
        ),
    )
    show_cases.add_argument(
        "case_args",
        nargs="*",
        default=[],
        help="optional <case_id> or detail <case_id>",
    )
    show_cases.add_argument("--limit", type=int, default=50)

    show_ztna = show_sub.add_parser(
        "ztna",
        help="Pomerium private apps / HTTP ZTNA (Headscale later; ≠ show network)",
    )
    show_ztna_sub = show_ztna.add_subparsers(dest="show_ztna_cmd", required=True)
    show_ztna_sub.add_parser("status", help="GET /api/v1/ztna/status")
    show_ztna_sub.add_parser("apps", help="GET /api/v1/ztna/apps")

    show_casb = show_sub.add_parser("casb", help="CASB-lite status/rules + AI-safe (PR17/PR17b)")
    show_casb_sub = show_casb.add_subparsers(dest="show_casb_cmd", required=True)
    show_casb_sub.add_parser("status", help="GET /api/v1/security/casb/status")
    show_casb_sub.add_parser("rules", help="GET /api/v1/security/casb/rules")
    show_casb_sub.add_parser(
        "ai-safe",
        help="GET /api/v1/security/casb/ai-safe (Licensed; usage+templates; not full SaaS API CASB)",
    )
    show_casb_usage = show_casb_sub.add_parser(
        "ai-usage",
        help="GET /api/v1/security/casb/ai-safe/usage (proxy-log counts; no content inspection)",
    )
    show_casb_usage.add_argument("--hours", type=int, default=24, help="Lookback hours (1–168)")
    show_casb_usage.add_argument(
        "--trend",
        action="store_true",
        help="PR31: return AI-safe status including 7d trend (no content inspection)",
    )
    show_casb_sub.add_parser(
        "ai-policies",
        help="GET /api/v1/security/casb/ai-safe/policies",
    )

    show_opa = show_sub.add_parser("opa", help="OPA readable-policy status (M3)")
    show_opa_sub = show_opa.add_subparsers(dest="show_opa_cmd", required=True)
    show_opa_sub.add_parser("status", help="GET /api/v1/opa/status")

    show_sub.add_parser("packs", help="GET /api/v1/policy/packs")
    show_ab = show_sub.add_parser("audit-bundle", help="Auditor ZIP status/preview (F)")
    show_ab_sub = show_ab.add_subparsers(dest="show_audit_bundle_cmd", required=False)
    show_ab_sub.add_parser("status", help="GET /api/v1/audit/bundle/status")
    show_ab_sub.add_parser("preview", help="GET /api/v1/audit/bundle/preview")
    show_sub.add_parser("sites", help="GET /api/v1/fleet/sites (multi-site honesty)")
    show_sub.add_parser(
        "honesty",
        help="GET /api/v1/honesty/status (PR10 CI lock catalog; tray notify not shipped)",
    )
    show_sub.add_parser(
        "preflight",
        help="P0: restore-envoy :80 preflight + show honesty (no TLS repair under ForceCommand)",
    )
    show_sub.add_parser(
        "siem",
        help="GET /admin/integrations/log-export (off-box SIEM sink; does not replace SIEM)",
    )
    show_webhooks = show_sub.add_parser(
        "webhooks",
        help="GET /api/v1/security/webhooks/status (outbound notify + inbound stub; not a SOAR platform)",
    )
    show_webhooks_sub = show_webhooks.add_subparsers(dest="show_webhooks_cmd", required=False)
    show_webhooks_sub.add_parser(
        "inbound",
        help="Show inbound SOAR ack stub status (nested under webhooks status)",
    )
    show_sub.add_parser(
        "mail-pack",
        help="GET /api/v1/security/mail-pack (optional Rspamd pack; not on-box mail)",
    )
    show_sub.add_parser(
        "urlvet-pack",
        help="GET /api/v1/security/urlvet-pack (optional url.vet pack; not Safe Browsing)",
    )
    show_compliance = show_sub.add_parser(
        "compliance",
        help=(
            "PR29 suspected unproxied list (DNS-without-proxy signal only). "
            "Does not detect full bypass/VPN/non-enrolled/offline. Not bypass prevention."
        ),
    )
    show_comp_sub = show_compliance.add_subparsers(dest="show_compliance_cmd", required=True)
    show_comp_sub.add_parser(
        "proxy",
        help="GET /api/v1/security/proxy-compliance/status",
    )
    show_email = show_sub.add_parser(
        "email",
        help="PR25 external email.link emitter (not a mail gateway; no on-box mail server)",
    )
    show_email_sub = show_email.add_subparsers(dest="show_email_cmd", required=True)
    show_email_sub.add_parser(
        "integration",
        help="GET /admin/integrations/email (not_configured until source accepted)",
    )
    show_sub.add_parser("rbi", help="GET /admin/rbi/status")
    show_sub.add_parser(
        "sku",
        help="Read-only SKU overlay + sidecar env (never amastanctl --apply --confirm)",
    )
    show_sub.add_parser("system-health", help="GET /api/dashboard/system-health")
    show_sub.add_parser("health-details", help="GET /api/dashboard/health-details")
    show_sub.add_parser("leader", help="GET /api/dashboard/operations (background leader view)")
    show_sub.add_parser("sessions", help="GET /admin/sessions (admin BFF sessions)")
    show_sub.add_parser("running-config", help="GET /admin/export-config (superadmin)")

    show_blocklist = show_sub.add_parser("blocklist", help="GET /admin/blocklist")
    show_blocklist.add_argument("--page", type=int, default=1)
    show_blocklist.add_argument("--page-size", type=int, default=50)
    show_blocklist.add_argument("--q", default="")

    show_whitelist = show_sub.add_parser("whitelist", help="GET /admin/whitelist")
    show_whitelist.add_argument("--page", type=int, default=1)
    show_whitelist.add_argument("--page-size", type=int, default=50)
    show_whitelist.add_argument("--q", default="")

    show_appeals = show_sub.add_parser("appeals", help="GET /admin/appeals")
    show_appeals.add_argument("--status", default="")
    show_appeals.add_argument("--limit", type=int, default=20)

    show_audit = show_sub.add_parser(
        "audit",
        help="GET /admin/audit (list) or GET /admin/audit/verify",
    )
    show_audit.add_argument(
        "--verify",
        action="store_true",
        help="GET /admin/audit/verify (tamper-evident chain)",
    )
    show_audit.add_argument("--limit", type=int, default=20, help="list page size (ignored with --verify)")
    show_audit.add_argument("--tenant-id", default="", dest="tenant_id", help="optional tenant filter")

    p_show_identity = show_sub.add_parser("identity", help="Identity federation read endpoints")
    show_identity_sub = p_show_identity.add_subparsers(dest="show_identity_cmd", required=True)
    show_identity_sub.add_parser(
        "ldap",
        help="GET /admin/identity/ldap (bind password never in argv or output)",
    )
    show_computers = show_identity_sub.add_parser(
        "computers",
        help="GET /admin/directory/computers (includes inferred or explicit computers_dn)",
    )
    show_computers.add_argument("--search", default="", help="optional AD computer name/DNS filter")
    show_identity_sub.add_parser(
        "team-rules",
        help="GET /api/v1/admin/identity/team-rules (ff_2; saved, not applied; not SSO/MFA replace)",
    )
    show_sub.add_parser(
        "runbooks",
        help=(
            "GET /api/v1/admin/runbooks — static YAML catalog; "
            "not shell; not SOAR; one audit row per run"
        ),
    )
    show_sub.add_parser(
        "runbook-runs",
        help="GET /api/v1/admin/runbooks/runs (audit trail of runbook executions)",
    )

    p_show_network = show_sub.add_parser("network", help="Network read endpoints")
    show_network_sub = p_show_network.add_subparsers(dest="show_network_cmd", required=True)
    show_network_sub.add_parser("status", help="GET /admin/network/status")
    show_network_sub.add_parser("interfaces", help="GET /admin/network/interfaces")
    show_network_sub.add_parser(
        "dns",
        help="GET /admin/network/dns upstream resolvers (blocklists → show dns)",
    )
    show_network_sub.add_parser("client-gateway", help="GET /admin/network/client-gateway")
    show_network_sub.add_parser("isolation", help="GET /admin/network/isolation")
    show_network_sub.add_parser(
        "internet-check",
        help="GET /admin/network/internet-check: addresses the internet check uses (superadmin)",
    )

    p_show_resources = show_sub.add_parser("resources", help="Resource usage endpoints")
    show_resources_sub = p_show_resources.add_subparsers(dest="show_resources_cmd", required=True)
    show_resources_sub.add_parser("logs", help="GET /api/logs/loki/stats")

    p_show_logs = show_sub.add_parser("logs", help="Read logs endpoints")
    _add_show_logs_parsers(p_show_logs)

    p_logs = sub.add_parser("logs", help="Logs operations")
    _add_top_logs_parsers(p_logs)

    # W9-6: "Use my monitoring" (Grafana, Loki, Promtail, Tempo, otel-collector, cAdvisor off;
    # Prometheus and alerts stay on).
    p_mon = sub.add_parser("monitoring", help="Use my monitoring switch")
    mon_sub = p_mon.add_subparsers(dest="monitoring_cmd", required=True)
    p_own = mon_sub.add_parser("own", help="GET|PUT /admin/monitoring/own (superadmin)")
    p_own.add_argument("own_cmd", choices=("on", "off", "status"))

    p_backup = sub.add_parser("backup", help="Backup operations")
    backup_sub = p_backup.add_subparsers(dest="backup_cmd", required=True)
    backup_sub.add_parser("create", help="POST /api/backup/create")
    backup_sub.add_parser("list", help="GET /api/backups")
    restore = backup_sub.add_parser("restore", help="POST /api/backup/restore (destructive)")
    restore.add_argument("filename")
    restore.add_argument("--confirm", action="store_true", help="required safety confirmation")
    dl = backup_sub.add_parser("download", help="GET /api/backup/download/{filename}")
    dl.add_argument("filename")
    dl.add_argument("--output", default="", help="local output path")

    p_cfg = sub.add_parser("configure", help="Mutating sidecar configuration")
    cfg_sub = p_cfg.add_subparsers(dest="configure_cmd", required=True)

    cfg_identity = cfg_sub.add_parser("identity", help="Directory identity (LDAP) ops")
    cfg_identity_sub = cfg_identity.add_subparsers(dest="identity_cmd", required=True)
    cfg_ldap_test = cfg_identity_sub.add_parser(
        "ldap-test",
        help="POST /admin/identity/ldap/test (password from LDAP_BIND_PASSWORD / prompt — never argv)",
    )
    cfg_ldap_test.add_argument("--connection-url", default="", dest="connection_url")
    cfg_ldap_test.add_argument("--bind-dn", default="", dest="bind_dn")
    cfg_ldap_test.add_argument("--users-dn", default="", dest="users_dn")
    cfg_ldap_test.add_argument("--user-object-class", default="", dest="user_object_class")
    cfg_ldap_test.add_argument("--start-tls", action="store_true", dest="start_tls")
    cfg_login_smoke = cfg_identity_sub.add_parser(
        "login-smoke",
        help="POST /admin/identity/ldap/login-smoke (PR19b; password via LDAP_TEST_PASSWORD — never argv)",
    )
    cfg_login_smoke.add_argument(
        "--username",
        default="",
        help="Directory user (default LDAP_TEST_USER)",
    )
    cfg_team_rule = cfg_identity_sub.add_parser(
        "team-rule",
        help="PUT /api/v1/admin/identity/team-rules (ff_2 group→allow|block|monitor, saved not applied; --confirm)",
    )
    cfg_team_rule.add_argument("--group", required=True)
    cfg_team_rule.add_argument(
        "--action",
        required=True,
        choices=("allow", "block", "monitor"),
    )
    cfg_team_rule.add_argument("--note", default="")
    cfg_team_rule.add_argument("--confirm", action="store_true", help="required safety confirmation")

    cfg_shadow = cfg_sub.add_parser(
        "shadow-it",
        help="Shadow IT polish accept-risk / action (PR17c+ff_3; --confirm required)",
    )
    cfg_shadow_sub = cfg_shadow.add_subparsers(dest="shadow_it_cmd", required=True)
    cfg_shadow_accept = cfg_shadow_sub.add_parser(
        "accept",
        help="POST /admin/shadow-it/accept (operator reason required)",
    )
    cfg_shadow_accept.add_argument("--host", required=True)
    cfg_shadow_accept.add_argument("--reason", required=True, help="Operator justification")
    cfg_shadow_accept.add_argument(
        "--template",
        default="accept_risk",
        choices=["monitor", "suggest_rbi", "sanction", "accept_risk", "allow", "block"],
    )
    cfg_shadow_accept.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_shadow_action = cfg_shadow_sub.add_parser(
        "action",
        help="POST /admin/shadow-it/action allow|block|monitor|accept_risk (ff_3; --confirm)",
    )
    cfg_shadow_action.add_argument("--host", required=True)
    cfg_shadow_action.add_argument(
        "--action",
        required=True,
        choices=["allow", "block", "monitor", "accept_risk", "suggest_rbi", "sanction"],
    )
    cfg_shadow_action.add_argument("--reason", required=True)
    cfg_shadow_action.add_argument("--confirm", action="store_true", help="required safety confirmation")

    cfg_compliance = cfg_sub.add_parser(
        "compliance",
        help=(
            "PR29 proxy compliance (seed/ignore suspected unproxied; --confirm). "
            "Signal only — not bypass prevention."
        ),
    )
    cfg_comp_sub = cfg_compliance.add_subparsers(dest="compliance_cmd", required=True)
    cfg_comp_proxy = cfg_comp_sub.add_parser("proxy", help="seed|ignore suspected DNS-without-proxy")
    cfg_comp_proxy_sub = cfg_comp_proxy.add_subparsers(dest="compliance_proxy_cmd", required=True)
    cfg_comp_seed = cfg_comp_proxy_sub.add_parser("seed", help="POST /api/v1/security/proxy-compliance/seed")
    cfg_comp_seed.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_comp_seed.add_argument("--client-ip", required=True, dest="client_ip")
    cfg_comp_seed.add_argument("--qname", default="", dest="qname")
    cfg_comp_seed.add_argument("--host", default="", help="alias for --qname")
    cfg_comp_seed.add_argument(
        "--proxy-matched",
        action="store_true",
        dest="proxy_matched",
        help="if set, no suspicion row is recorded (negative control)",
    )
    cfg_comp_seed.add_argument("--device-id", default="", dest="device_id")
    cfg_comp_ign = cfg_comp_proxy_sub.add_parser("ignore", help="POST /api/v1/security/proxy-compliance/ignore")
    cfg_comp_ign.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_comp_ign.add_argument("--client-ip", required=True, dest="client_ip")
    cfg_comp_ign.add_argument("--qname", default="", dest="qname")
    cfg_comp_ign.add_argument("--host", default="")

    cfg_webhooks = cfg_sub.add_parser(
        "webhooks",
        help="PR26 outbound case webhook notify (HTTP POST only; not a SOAR platform; --confirm)",
    )
    cfg_webhooks_sub = cfg_webhooks.add_subparsers(dest="webhooks_cmd", required=True)
    cfg_wh_notify = cfg_webhooks_sub.add_parser(
        "notify",
        help="POST /api/v1/security/webhooks/configure",
    )
    cfg_wh_notify.add_argument("--url", required=True, help="http(s) receiver URL")
    cfg_wh_notify.add_argument("--max-attempts", type=int, default=3, dest="max_attempts")
    cfg_wh_notify.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_wh_clear = cfg_webhooks_sub.add_parser("clear", help="POST /api/v1/security/webhooks/clear")
    cfg_wh_clear.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_wh_test = cfg_webhooks_sub.add_parser("test", help="POST /api/v1/security/webhooks/test")
    cfg_wh_test.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_wh_inbound = cfg_webhooks_sub.add_parser(
        "inbound",
        help="BG-6 inbound SOAR ack stub (not a SOAR platform; --confirm)",
    )
    cfg_wh_inbound_sub = cfg_wh_inbound.add_subparsers(dest="webhooks_inbound_cmd", required=True)
    cfg_wh_in_accept = cfg_wh_inbound_sub.add_parser(
        "accept",
        help="POST /api/v1/security/webhooks/inbound/accept",
    )
    cfg_wh_in_accept.add_argument("--token", default="", help="optional token (generated if empty)")
    cfg_wh_in_accept.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_wh_in_clear = cfg_wh_inbound_sub.add_parser(
        "clear",
        help="POST /api/v1/security/webhooks/inbound/clear",
    )
    cfg_wh_in_clear.add_argument("--confirm", action="store_true", help="required safety confirmation")

    cfg_pack = cfg_sub.add_parser(
        "pack",
        help="BG-4/BG-11 optional mail|urlvet pack accept/clear (off by default; --confirm)",
    )
    cfg_pack.add_argument("pack_name", choices=("mail", "urlvet"))
    cfg_pack_sub = cfg_pack.add_subparsers(dest="pack_cmd", required=True)
    cfg_pack_accept = cfg_pack_sub.add_parser("accept", help="Named-buyer accept pack profile")
    cfg_pack_accept.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_pack_clear = cfg_pack_sub.add_parser("clear", help="Clear pack accept → not_configured")
    cfg_pack_clear.add_argument("--confirm", action="store_true", help="required safety confirmation")

    cfg_email = cfg_sub.add_parser(
        "email",
        help="PR25 external email.link emitter (not a mail gateway; --confirm required)",
    )
    cfg_email_sub = cfg_email.add_subparsers(dest="email_cmd", required=True)
    cfg_email_int = cfg_email_sub.add_parser(
        "integration",
        help="Accept/clear external mailer source",
    )
    cfg_email_int_sub = cfg_email_int.add_subparsers(dest="email_integration_cmd", required=True)
    cfg_email_accept = cfg_email_int_sub.add_parser(
        "accept",
        help="POST /admin/integrations/email/accept",
    )
    cfg_email_accept.add_argument(
        "--source-label",
        default="external-mailer",
        dest="source_label",
        help="Label for the external mailer (not an on-box MTA)",
    )
    cfg_email_accept.add_argument("--token", default="", help="Optional shared secret for X-SWG-Email-Emitter-Token")
    cfg_email_accept.add_argument(
        "--rotate-token",
        action="store_true",
        dest="rotate_token",
        help="Force-generate a new emitter token",
    )
    cfg_email_accept.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_email_clear = cfg_email_int_sub.add_parser(
        "clear",
        help="POST /admin/integrations/email/clear (back to not_configured)",
    )
    cfg_email_clear.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_email_link = cfg_email_sub.add_parser(
        "link",
        help="POST /api/v1/integrations/email/link (lab/external event; idempotent email_id)",
    )
    cfg_email_link.add_argument("--email-id", required=True, dest="email_id")
    cfg_email_link.add_argument("--message-id", default="", dest="message_id")
    cfg_email_link.add_argument("--mail-from", default="", dest="mail_from")
    cfg_email_link.add_argument("--subject", default="")
    cfg_email_link.add_argument("--link-url", default="", dest="link_url")
    cfg_email_link.add_argument("--host", default="")
    cfg_email_link.add_argument("--person", default="")
    cfg_email_link.add_argument("--trace-id", default="", dest="trace_id")
    cfg_email_link.add_argument("--summary", default="")
    cfg_email_link.add_argument("--confirm", action="store_true", help="required safety confirmation")

    cfg_phish = cfg_sub.add_parser("phish", help="Trap-page warn probe (warn-only)")
    cfg_phish_sub = cfg_phish.add_subparsers(dest="phish_cmd", required=True)
    cfg_phish_check = cfg_phish_sub.add_parser(
        "check",
        help="POST /api/v1/security/phish/check (never block-by-default)",
    )
    cfg_phish_check.add_argument("url", help="URL or host to probe")
    cfg_phish_check.add_argument(
        "--include-html",
        action="store_true",
        dest="include_html",
        help="include warn interstitial HTML in JSON",
    )

    cfg_dlp = cfg_sub.add_parser("dlp", help="DLP compliance queue ops (PR20; not CRM)")
    cfg_dlp_sub = cfg_dlp.add_subparsers(dest="configure_dlp_cmd", required=True)
    cfg_dlp_queue = cfg_dlp_sub.add_parser(
        "queue",
        help="Seed or transition DLP to-do queue (--confirm required)",
    )
    cfg_dlp_queue_sub = cfg_dlp_queue.add_subparsers(dest="dlp_queue_cmd", required=True)
    cfg_q_seed = cfg_dlp_queue_sub.add_parser("seed", help="POST /api/v1/admin/dlp/queue/seed")
    cfg_q_seed.add_argument("--rule", default="pr20.queue.seed")
    cfg_q_seed.add_argument("--dest-host", default="seed.pr20.lab", dest="dest_host")
    cfg_q_seed.add_argument("--user-id", default="pr20-seed-user", dest="user_id")
    cfg_q_seed.add_argument("--notes", default="PR20 queue seed")
    cfg_q_seed.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_q_set = cfg_dlp_queue_sub.add_parser(
        "set",
        help="PATCH /api/v1/admin/dlp/events/{id}/case (notes required for resolved/dismissed)",
    )
    cfg_q_set.add_argument("--event-id", required=True, dest="event_id")
    cfg_q_set.add_argument(
        "--status",
        required=True,
        choices=("open", "under_review", "dismissed", "resolved", "new", "assigned", "false_positive"),
    )
    cfg_q_set.add_argument("--notes", default=None)
    cfg_q_set.add_argument("--assignee", default=None)
    cfg_q_set.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_q_assign = cfg_dlp_queue_sub.add_parser(
        "assign",
        help="ff_15: assign analyst → under_review (--assignee; --confirm)",
    )
    cfg_q_assign.add_argument("--event-id", required=True, dest="event_id")
    cfg_q_assign.add_argument("--assignee", required=True)
    cfg_q_assign.add_argument("--notes", default=None)
    cfg_q_assign.add_argument("--confirm", action="store_true")
    cfg_q_fa = cfg_dlp_queue_sub.add_parser(
        "false-alarm",
        help="ff_15: mark false alarm → dismissed (notes required; --confirm)",
    )
    cfg_q_fa.add_argument("--event-id", required=True, dest="event_id")
    cfg_q_fa.add_argument("--notes", required=True)
    cfg_q_fa.add_argument("--confirm", action="store_true")
    cfg_q_res = cfg_dlp_queue_sub.add_parser(
        "resolve",
        help="ff_15: resolve with notes (--confirm)",
    )
    cfg_q_res.add_argument("--event-id", required=True, dest="event_id")
    cfg_q_res.add_argument("--notes", required=True)
    cfg_q_res.add_argument("--assignee", default=None)
    cfg_q_res.add_argument("--confirm", action="store_true")

    cfg_blocklist = cfg_sub.add_parser("blocklist", help="Blocklist add/remove")
    cfg_bl_sub = cfg_blocklist.add_subparsers(dest="blocklist_cmd", required=True)
    cfg_bl_add = cfg_bl_sub.add_parser("add", help="POST /admin/blocklist/add")
    cfg_bl_add.add_argument("domain")
    cfg_bl_rm = cfg_bl_sub.add_parser("remove", help="POST /admin/blocklist/remove")
    cfg_bl_rm.add_argument("domain")

    cfg_whitelist = cfg_sub.add_parser("whitelist", help="Whitelist add/remove")
    cfg_wl_sub = cfg_whitelist.add_subparsers(dest="whitelist_cmd", required=True)
    cfg_wl_add = cfg_wl_sub.add_parser("add", help="POST /admin/whitelist/add")
    cfg_wl_add.add_argument("domain")
    cfg_wl_rm = cfg_wl_sub.add_parser("remove", help="POST /admin/whitelist/remove")
    cfg_wl_rm.add_argument("domain")

    cfg_network = cfg_sub.add_parser("network", help="Network apply/confirm/rollback")
    cfg_network_sub = cfg_network.add_subparsers(dest="network_cmd", required=True)
    cfg_network_sub.add_parser("apply")
    cfg_network_sub.add_parser("confirm")
    cfg_network_sub.add_parser("rollback")
    cfg_desired = cfg_network_sub.add_parser("desired", help="PUT /admin/network/desired JSON")
    cfg_desired.add_argument("--file", default="", help="JSON file (default stdin)")
    cfg_iso = cfg_network_sub.add_parser("isolation", help="Set plane isolation on the desired document")
    cfg_iso.add_argument("--mode", choices=["isolated", "linked"], required=True)
    cfg_net_dns = cfg_network_sub.add_parser(
        "dns",
        help="Refused: resolvers are set in /opt/amastan/.env (SWG_PROXY_DNS_RESOLVERS); see show network dns",
    )
    cfg_net_dns.add_argument("resolvers", nargs="+", help="upstream resolver IP addresses")
    cfg_inet = cfg_network_sub.add_parser(
        "internet-check",
        help="Internet check addresses (Health 'Internet / upstream'; superadmin; overrides the environment)",
    )
    cfg_inet_sub = cfg_inet.add_subparsers(dest="internet_check_cmd", required=True)
    cfg_inet_set = cfg_inet_sub.add_parser("set", help="PUT /admin/network/internet-check")
    cfg_inet_set.add_argument("--targets", nargs="+", required=True, help="public IPv4 address:port, e.g. 9.9.9.9:443")
    cfg_inet_set.add_argument("--dns-name", required=True, help="public name asked to the DNS servers, e.g. example.com")
    cfg_inet_test = cfg_inet_sub.add_parser("test", help="POST /admin/network/internet-check/test (one check now)")
    cfg_inet_test.add_argument("--targets", nargs="+", default=None, help="check these instead of the saved ones")
    cfg_inet_test.add_argument("--dns-name", default=None, help="ask this name instead of the saved one")
    cfg_inet_sub.add_parser("reset", help="DELETE /admin/network/internet-check (back to environment/default)")

    cfg_appeal = cfg_sub.add_parser("appeal", help="Approve or deny URL block appeals")
    cfg_appeal_sub = cfg_appeal.add_subparsers(dest="appeal_cmd", required=True)
    cfg_appeal_approve = cfg_appeal_sub.add_parser("approve", help="POST /admin/appeals/approve")
    cfg_appeal_approve.add_argument("appeal_id")
    cfg_appeal_deny = cfg_appeal_sub.add_parser("deny", help="POST /admin/appeals/deny")
    cfg_appeal_deny.add_argument("appeal_id")

    cfg_dns = cfg_sub.add_parser(
        "dns",
        help=(
            "Blocky Amastan denylist + operator mode (resolvers → configure network dns). "
            "Does not claim guaranteed DNS filtering."
        ),
    )
    cfg_dns_sub = cfg_dns.add_subparsers(dest="dns_cmd", required=True)
    cfg_dns_mode = cfg_dns_sub.add_parser(
        "mode",
        help="PUT /api/v1/admin/dns/mode — operator enforcing|off (R27-B; not auto-enable)",
    )
    cfg_dns_mode.add_argument(
        "mode",
        choices=("enforcing", "off"),
        help="enforcing enables block path; off returns not_configured",
    )
    cfg_dns_mode.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_dns_block = cfg_dns_sub.add_parser("block", help="POST /api/v1/admin/dns/block")
    cfg_dns_block.add_argument("domain")
    cfg_dns_block.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_dns_unblock = cfg_dns_sub.add_parser("unblock", help="DELETE /api/v1/admin/dns/block")
    cfg_dns_unblock.add_argument("domain")
    cfg_dns_unblock.add_argument("--confirm", action="store_true", help="required safety confirmation")

    cfg_intel = cfg_sub.add_parser("intel", help="Threat intel sync")
    cfg_intel_sub = cfg_intel.add_subparsers(dest="intel_cmd", required=True)
    cfg_intel_refresh = cfg_intel_sub.add_parser("refresh", help="POST /api/v1/intel/refresh")
    cfg_intel_refresh.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_intel_refresh.add_argument(
        "--airgap",
        action="store_true",
        help="Force air-gap mirror path",
    )

    cfg_siem = cfg_sub.add_parser(
        "siem",
        help="Off-box SIEM syslog/webhook (PR16; sends to your SIEM — does not replace SIEM)",
    )
    cfg_siem_sub = cfg_siem.add_subparsers(dest="siem_cmd", required=True)
    cfg_siem_sink = cfg_siem_sub.add_parser("sink", help="PUT /admin/integrations/log-export")
    cfg_siem_sink.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_siem_sink.add_argument("--enabled", action="store_true", help="enable forwarding")
    cfg_siem_sink.add_argument(
        "--destination",
        choices=("syslog", "webhook", "none"),
        default="syslog",
    )
    cfg_siem_sink.add_argument("--host", default="", help="syslog host")
    cfg_siem_sink.add_argument("--port", type=int, default=514, help="syslog UDP port")
    cfg_siem_sink.add_argument(
        "--format",
        choices=("json", "cef", "leef"),
        default="cef",
        help="export line format",
    )
    cfg_siem_sink.add_argument("--webhook-url", default="", dest="webhook_url")
    cfg_siem_sink.add_argument(
        "--no-cases",
        action="store_true",
        help="exclude investigation_cases from export",
    )

    cfg_cases = cfg_sub.add_parser("cases", help="One-story case lab helpers")
    cfg_cases_sub = cfg_cases.add_subparsers(dest="cases_cmd", required=True)
    cfg_cases_seed = cfg_cases_sub.add_parser("seed", help="POST /api/v1/cases/seed")
    cfg_cases_seed.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_cases_seed.add_argument("--host", default="")
    cfg_cases_seed.add_argument("--person", default="")
    cfg_cases_seed.add_argument("--device-id", default="", dest="device_id")
    cfg_cases_seed.add_argument("--hostname", default="")
    cfg_cases_seed.add_argument("--site", default="")
    cfg_cases_seed.add_argument("--sha256", default="")
    cfg_cases_seed.add_argument("--signature", default="")
    cfg_cases_seed.add_argument("--verdict", default="")
    cfg_cases_seed.add_argument("--kind", default="lab.seed")
    cfg_cases_seed.add_argument("--summary", default="")
    cfg_cases_seed.add_argument("--trace-id", default="", dest="trace_id")
    cfg_cases_seed.add_argument(
        "--message-id",
        default="",
        dest="message_id",
        help="PR21 email_refs: Message-ID for email.link / lab.email_link seed",
    )
    cfg_cases_seed.add_argument("--mail-from", default="", dest="mail_from")
    cfg_cases_seed.add_argument("--subject", default="")
    cfg_cases_seed.add_argument("--link-url", default="", dest="link_url")
    cfg_cases_export = cfg_cases_sub.add_parser(
        "export",
        help="POST /api/v1/cases/{id}/export (single-case ZIP; not SIEM/HSM)",
    )
    cfg_cases_export.add_argument("case_id", help="investigation case ObjectId")
    cfg_cases_export.add_argument(
        "--output",
        "-o",
        default=None,
        help="where to save the ZIP (default: the name the appliance sends, else case-<id>.zip)",
    )
    cfg_cases_export.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_cases_patch = cfg_cases_sub.add_parser(
        "patch",
        help="PATCH /api/v1/cases/{id} (PR26 escalate → investigating triggers webhook)",
    )
    cfg_cases_patch.add_argument("--case-id", required=True, dest="case_id")
    cfg_cases_patch.add_argument(
        "--status",
        default="",
        choices=("", "open", "investigating", "resolved", "false_positive"),
    )
    cfg_cases_patch.add_argument("--person", default="")
    cfg_cases_patch.add_argument(
        "--reason", default="", help="why (required with --status false_positive; at most 512 characters)"
    )
    cfg_cases_patch.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_cases_action = cfg_cases_sub.add_parser(
        "action",
        help="BG-6 case action stub notify|false-alarm only (not playbook/ticketing; --confirm)",
    )
    cfg_cases_action.add_argument("--case-id", required=True, dest="case_id")
    cfg_cases_action.add_argument(
        "action",
        choices=("notify", "false-alarm"),
        help="Bounded stubs only — no block IOC / playbook",
    )
    cfg_cases_action.add_argument("--reason", required=True, help="operator justification")
    cfg_cases_action.add_argument("--confirm", action="store_true", help="required safety confirmation")

    cfg_casb = cfg_sub.add_parser("casb", help="CASB-lite / AI-safe decide + PR17b policy (PR17)")
    cfg_casb_sub = cfg_casb.add_subparsers(dest="casb_cmd", required=True)
    cfg_casb_decide = cfg_casb_sub.add_parser("decide", help="POST /api/v1/policy/casb")
    cfg_casb_decide.add_argument("host")
    cfg_casb_decide.add_argument("--path", default="/")
    cfg_casb_decide.add_argument("--method", default="GET")
    cfg_casb_decide.add_argument(
        "--user",
        default="",
        help="C0b: Access allowlist principal (UPN / sAM)",
    )
    cfg_casb_decide.add_argument(
        "--content-disposition",
        default="",
        dest="content_disposition",
        help="R28-C: pass Content-Disposition for block_download",
    )
    cfg_casb_ai = cfg_casb_sub.add_parser(
        "ai-safe",
        help="POST /api/v1/policy/casb/ai-safe (allow_view/block_upload; not full SaaS API CASB)",
    )
    cfg_casb_ai.add_argument("host")
    cfg_casb_ai.add_argument("--path", default="/")
    cfg_casb_ai.add_argument("--method", default="GET")
    cfg_casb_pol = cfg_casb_sub.add_parser(
        "ai-policy",
        help="PUT /api/v1/policy/casb/ai-safe/policy (PR17b; --confirm required)",
    )
    cfg_casb_pol.add_argument("--host", required=True, help="gen-AI host (CASB_AI_SAFE_HOSTS)")
    cfg_casb_pol.add_argument(
        "--template",
        required=True,
        choices=["allow_view", "block_upload", "block_download", "monitor"],
        help="Per-host template",
    )
    cfg_casb_pol.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_casb_seed = cfg_casb_sub.add_parser(
        "ai-seed-usage",
        help="POST /api/v1/policy/casb/ai-safe/seed-usage (lab; --confirm required)",
    )
    cfg_casb_seed.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_casb_app = cfg_casb_sub.add_parser(
        "app-rule",
        help="R28-C PUT /api/v1/policy/casb/app-rule (allow_view|block_download|…)",
    )
    cfg_casb_app.add_argument("--host", required=True)
    cfg_casb_app.add_argument(
        "--action",
        required=True,
        choices=["allow_view", "block_download", "block_upload", "monitor", "block", "allow"],
    )
    cfg_casb_app.add_argument("--path-prefix", default="", dest="path_prefix")
    cfg_casb_app.add_argument(
        "--rule-id",
        default="",
        dest="rule_id",
        help="Stable rule_id (= Access casb_app system id for grants)",
    )
    cfg_casb_app.add_argument("--confirm", action="store_true", help="required safety confirmation")

    cfg_opa = cfg_sub.add_parser("opa", help="OPA evaluate via sidecar facade (M3)")
    cfg_opa_sub = cfg_opa.add_subparsers(dest="opa_cmd", required=True)
    cfg_opa_eval = cfg_opa_sub.add_parser("evaluate", help="POST /api/v1/opa/evaluate")
    cfg_opa_eval.add_argument("--host", default="")
    cfg_opa_eval.add_argument("--user", default="")
    cfg_opa_eval.add_argument("--method", default="GET")
    cfg_opa_eval.add_argument("--device-id", default="", dest="device_id")

    cfg_packs = cfg_sub.add_parser("packs", help="Policy pack import (M3 / PR28 sector)")
    cfg_packs_sub = cfg_packs.add_subparsers(dest="packs_cmd", required=True)
    cfg_packs_demo = cfg_packs_sub.add_parser("import-demo", help="POST lab-demo pack")
    cfg_packs_demo.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_packs_demo.add_argument(
        "--dry-run",
        action="store_true",
        dest="dry_run",
        help="preview delta + allowlist conflicts (no write)",
    )
    cfg_packs_imp = cfg_packs_sub.add_parser("import", help="POST /api/v1/policy/import-pack")
    cfg_packs_imp.add_argument(
        "file",
        nargs="?",
        default="",
        help="YAML pack path (or use --pack)",
    )
    cfg_packs_imp.add_argument(
        "--pack",
        default="",
        help="named sector pack: edu|bank|gov|*-hardened|lab-demo",
    )
    cfg_packs_imp.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_packs_imp.add_argument(
        "--confirm-removes",
        action="store_true",
        dest="confirm_removes",
        help="R28-A: required when delta includes removes_existing_rule",
    )
    cfg_packs_imp.add_argument(
        "--dry-run",
        action="store_true",
        dest="dry_run",
        help="preview delta + allowlist conflicts (no write)",
    )

    cfg_policy = cfg_sub.add_parser(
        "policy",
        help="PR28/R28 packs + readable rules preview",
    )
    cfg_policy_sub = cfg_policy.add_subparsers(dest="policy_cmd", required=True)
    cfg_pol_imp = cfg_policy_sub.add_parser(
        "import-pack",
        help="POST /api/v1/policy/import-pack (delta apply; --dry-run for preview)",
    )
    cfg_pol_imp.add_argument(
        "--file",
        default="",
        help="path to YAML pack",
    )
    cfg_pol_imp.add_argument(
        "--pack",
        default="",
        help="named sector pack: edu|bank|gov|*-hardened|lab-demo",
    )
    cfg_pol_imp.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_pol_imp.add_argument(
        "--confirm-removes",
        action="store_true",
        dest="confirm_removes",
        help="R28-A: required when delta includes removes_existing_rule",
    )
    cfg_pol_imp.add_argument(
        "--dry-run",
        action="store_true",
        dest="dry_run",
        help="preview delta + allowlist conflicts (no write)",
    )
    cfg_pol_rego = cfg_policy_sub.add_parser(
        "rego",
        help="R28-D readable rules Rego preview (apply buyer-gated)",
    )
    cfg_pol_rego.add_argument(
        "--preview",
        action="store_true",
        help="explicit preview (default when --apply omitted)",
    )
    cfg_pol_rego.add_argument("--apply", action="store_true", help="attempt apply (gated)")
    cfg_pol_rego.add_argument("--confirm", action="store_true")
    cfg_pol_rego.add_argument("--subject", default="group")
    cfg_pol_rego.add_argument("--subject-value", default="finance", dest="subject_value")
    cfg_pol_rego.add_argument("--host", default="salesforce.com")
    cfg_pol_rego.add_argument("--method", default="GET")
    cfg_pol_rego.add_argument("--action", default="allow")
    cfg_pol_rego.add_argument("--path-prefix", default="", dest="path_prefix")

    cfg_ab = cfg_sub.add_parser("audit-bundle", help="Auditor ZIP (M3)")
    cfg_ab_sub = cfg_ab.add_subparsers(dest="audit_bundle_cmd", required=True)
    cfg_ab_create = cfg_ab_sub.add_parser("create", help="POST /api/v1/audit/bundle")
    cfg_ab_create.add_argument("--confirm", action="store_true", help="required safety confirmation")

    cfg_ztna = cfg_sub.add_parser(
        "ztna",
        help="Pomerium private apps (HTTP-only; Headscale later; not whole office network)",
    )
    cfg_ztna_sub = cfg_ztna.add_subparsers(dest="ztna_cmd", required=True)
    cfg_ztna_mode = cfg_ztna_sub.add_parser(
        "mode",
        help="PUT /api/v1/ztna/mode — operator enforcing|off (R27-C)",
    )
    cfg_ztna_mode.add_argument("mode", choices=("enforcing", "off"))
    cfg_ztna_mode.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_ztna_pa = cfg_ztna_sub.add_parser(
        "private-app",
        help="Alias: enable one HTTP app path (→ mode enforcing)",
    )
    cfg_ztna_pa.add_argument(
        "private_app_action",
        nargs="?",
        default="enable",
        choices=("enable",),
        help="enable (requires --confirm)",
    )
    cfg_ztna_pa.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_ztna_seed = cfg_ztna_sub.add_parser("seed-demo", help="POST /api/v1/ztna/apps/seed-demo")
    cfg_ztna_seed.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_ztna_up = cfg_ztna_sub.add_parser("upsert", help="POST /api/v1/ztna/apps")
    cfg_ztna_up.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_ztna_up.add_argument("--app-id", required=True, dest="app_id")
    cfg_ztna_up.add_argument("--name", default="")
    cfg_ztna_up.add_argument("--from-url", required=True, dest="from_url")
    cfg_ztna_up.add_argument("--to-url", required=True, dest="to_url")
    cfg_ztna_up.add_argument(
        "--allowed-domains",
        default="",
        dest="allowed_domains",
        help="comma-separated OIDC email domains (refused when non-empty for group-enforced apps)",
    )
    cfg_ztna_up.add_argument("--disabled", action="store_true", help="store app as disabled")
    cfg_ztna_rm = cfg_ztna_sub.add_parser("remove", help="DELETE /api/v1/ztna/apps/{id}")
    cfg_ztna_rm.add_argument("app_id")
    cfg_ztna_rm.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_ztna_ev = cfg_ztna_sub.add_parser("event", help="POST /api/v1/ztna/events (correlator seed)")
    cfg_ztna_ev.add_argument("--confirm", action="store_true", help="required safety confirmation")
    cfg_ztna_ev.add_argument("--result", choices=("grant", "deny"), default="grant")
    cfg_ztna_ev.add_argument("--app-id", default="", dest="app_id")
    cfg_ztna_ev.add_argument("--person", default="")
    cfg_ztna_ev.add_argument("--device-id", default="", dest="device_id")
    cfg_ztna_ev.add_argument("--summary", default="")

    cfg_gw = cfg_sub.add_parser("client-gateway", help="PUT /admin/network/client-gateway (proxy host/ports)")
    cfg_gw.add_argument("host", help="gateway hostname or IP published to clients")
    cfg_gw.add_argument("--http-port", type=int, default=80, help="HTTP proxy port (default 80)")
    cfg_gw.add_argument("--https-port", type=int, default=443, help="HTTPS proxy port (default 443)")
    cfg_gw.add_argument(
        "--bypass-list",
        default="localhost,127.0.0.1,*.local",
        help="comma-separated PAC bypass list",
    )
    cfg_gw.add_argument("--upstream-host", default="", help="optional parent proxy hostname")
    cfg_gw.add_argument("--upstream-port", type=int, default=8080, help="parent proxy port when upstream-host set")
    cfg_gw.add_argument(
        "--control-plane-url",
        default="",
        help="agent /pilot base URL (http/https). Empty = do not retarget enrolled agents",
    )

    cfg_admin_ui = cfg_sub.add_parser(
        "admin-ui",
        help="Admin UI scheme via sidecar /admin/preferences/admin-ui",
    )
    cfg_admin_ui_sub = cfg_admin_ui.add_subparsers(dest="admin_ui_cmd", required=True)
    cfg_admin_ui_scheme = cfg_admin_ui_sub.add_parser(
        "scheme",
        help="PUT /admin/preferences/admin-ui --scheme https --confirm",
    )
    cfg_admin_ui_scheme.add_argument(
        "--scheme",
        required=True,
        choices=("https",),
        help="https only; HTTP is the timed hatch",
    )
    cfg_admin_ui_scheme.add_argument(
        "--confirm",
        action="store_true",
        required=True,
        help="required: this is a deploy, not a live rewrite",
    )
    cfg_admin_ui_hatch = cfg_admin_ui_sub.add_parser(
        "hatch",
        help="PUT /admin/preferences/admin-ui hatch_hours (0.25–24)",
    )
    cfg_admin_ui_hatch.add_argument(
        "--hours",
        type=float,
        required=True,
        help="allow HTTP login hours while HTTPS stays on (0.25–24)",
    )

    cfg_ssh = cfg_sub.add_parser("ssh", help="SSH mode via sidecar /admin/preferences/ssh")
    cfg_ssh_sub = cfg_ssh.add_subparsers(dest="ssh_cmd", required=True)
    cfg_ssh_mode = cfg_ssh_sub.add_parser(
        "mode",
        help="PUT /admin/preferences/ssh (never prints or accepts passwords)",
    )
    cfg_ssh_mode.add_argument(
        "--mode",
        required=True,
        choices=_SSH_MODES,
        help="off | readonly | breakglass",
    )
    cfg_ssh_mode.add_argument(
        "--hours",
        type=float,
        default=2.0,
        help="breakglass duration hours (0.25–24; default 2)",
    )

    cfg_certs = cfg_sub.add_parser("certs", help="Certificate management via sidecar /admin/certificates")
    cfg_certs_sub = cfg_certs.add_subparsers(dest="certs_cmd", required=True)

    cfg_leaf = cfg_certs_sub.add_parser(
        "leaf-rotate",
        help="POST /admin/certificates/leaf/rotate",
    )
    cfg_leaf.add_argument("--common-name", default="", help="optional leaf CN override")
    cfg_leaf.add_argument("--dns-sans", default="", help="comma-separated DNS SANs")
    cfg_leaf.add_argument("--ip-sans", default="", help="comma-separated IP SANs")
    cfg_leaf.add_argument("--validity-days", type=int, default=None, help="leaf validity days (default LEAF_VALID_DAYS)")

    cfg_ca_start = cfg_certs_sub.add_parser(
        "ca-start",
        help="POST /admin/certificates/ca/rotate/start (guided; never silent)",
    )
    cfg_ca_start.add_argument("--common-name", required=True, help="required CA common name")
    cfg_ca_start.add_argument("--organization", default="")
    cfg_ca_start.add_argument("--organizational-unit", dest="organizational_unit", default="")
    cfg_ca_start.add_argument("--country", default="", help="2-letter country code")
    cfg_ca_start.add_argument("--validity-years", type=int, default=10)
    cfg_ca_start.add_argument("--key-size", type=int, default=2048, choices=(2048, 4096))

    cfg_ca_confirm = cfg_certs_sub.add_parser(
        "ca-confirm",
        help="POST /admin/certificates/ca/rotate/confirm (guided; requires --confirm)",
    )
    cfg_ca_confirm.add_argument(
        "--confirm",
        action="store_true",
        help="required safety confirmation (never silent CA promote)",
    )
    cfg_certs_sub.add_parser(
        "ca-abort",
        help="POST /admin/certificates/ca/rotate/abort (discard staged CA; keep backup/)",
    )

    p_policy = sub.add_parser("policy", help="Policy list download/upload workflows")
    policy_sub = p_policy.add_subparsers(dest="policy_cmd", required=True)

    wl_dl = policy_sub.add_parser("whitelist-download", help="GET /admin/whitelist/export")
    wl_dl.add_argument("--output", default="", help="output file path")

    bl_dl = policy_sub.add_parser("blocklist-download", help="GET /admin/blocklist/export")
    bl_dl.add_argument("--output", default="", help="output file path")

    tranco_dl = policy_sub.add_parser("tranco-download", help="GET /admin/whitelist/tranco/download")
    tranco_dl.add_argument("--output", default="", help="output file path")

    wl_refresh = policy_sub.add_parser(
        "whitelist-tranco-refresh",
        help="POST /admin/whitelist/tranco/refresh",
    )
    wl_refresh.add_argument("--wait", action="store_true", help="poll /admin/whitelist/jobs/{job_id}")

    wl_up = policy_sub.add_parser("whitelist-upload", help="POST /admin/whitelist/upload")
    wl_up.add_argument("file")
    wl_up.add_argument("--replace", action="store_true")
    wl_up.add_argument("--wait", action="store_true", help="poll /admin/whitelist/jobs/{job_id}")

    bl_up = policy_sub.add_parser("blocklist-upload", help="POST /admin/blocklist/upload")
    bl_up.add_argument("file")
    bl_up.add_argument("--replace", action="store_true")
    bl_up.add_argument("--wait", action="store_true", help="poll /admin/blocklist/jobs/{job_id}")

    bl_feed = policy_sub.add_parser(
        "blocklist-feed-refresh",
        help="POST /admin/blocklist/feed/refresh",
    )
    bl_feed.add_argument("--wait", action="store_true", help="poll /admin/blocklist/feed/jobs/{job_id}")

    bl_tranco = policy_sub.add_parser(
        "blocklist-tranco-refresh",
        help="POST /admin/blocklist/tranco/refresh",
    )
    bl_tranco.add_argument("--wait", action="store_true", help="poll /admin/blocklist/tranco/jobs/{job_id}")

    p_models = sub.add_parser("models", help="Model management helpers")
    models_sub = p_models.add_subparsers(dest="models_cmd", required=True)
    models_sub.add_parser("show-status", help="GET /admin/models/status")
    fetch_heavy = models_sub.add_parser("fetch-heavy", help="POST /admin/scripts/download_deberta/run")
    fetch_heavy.add_argument("--wait", action="store_true", help="poll /admin/scripts/executions")
    fetch_edge = models_sub.add_parser("fetch-edge", help="POST /admin/scripts/retrain_edge/run")
    fetch_edge.add_argument("--wait", action="store_true", help="poll /admin/scripts/executions")
    retrain_edge = models_sub.add_parser("retrain-edge-ai", help="alias for fetch-edge (retrain edge AI)")
    retrain_edge.add_argument("--wait", action="store_true", help="poll /admin/scripts/executions")
    mdl_dl = models_sub.add_parser("download", help="GET /admin/models/{edge_ai|heavy_ai}/export")
    mdl_dl.add_argument("model", choices=("edge_ai", "heavy_ai"))
    mdl_dl.add_argument("--output", default="", help="output tarball path")
    mdl_up = models_sub.add_parser("upload", help="POST /admin/models/{edge_ai|heavy_ai}/import")
    mdl_up.add_argument("model", choices=("edge_ai", "heavy_ai"))
    mdl_up.add_argument("file")
    mdl_up.add_argument("--confirm", action="store_true", help="required safety confirmation")
    mdl_reload = models_sub.add_parser("reload", help="POST /admin/models/{edge_ai|heavy_ai}/reload")
    mdl_reload.add_argument("model", choices=("edge_ai", "heavy_ai"))

    p_retrain = sub.add_parser("retrain", help="ML model retrain (superadmin script runner)")
    retrain_sub = p_retrain.add_subparsers(dest="retrain_cmd", required=True)
    retrain_edge_ai = retrain_sub.add_parser("edge-ai", help="Retrain edge_ai from Mongo feedback and reload Triton")
    retrain_edge_ai.add_argument("--wait", action="store_true", help="poll /admin/scripts/executions until complete")

    p_license = sub.add_parser("license", help="Break-glass licensing operations")
    license_sub = p_license.add_subparsers(dest="license_cmd", required=True)
    license_sub.add_parser("rotate-keys", help="Regenerate Ed25519 vendor keypair")
    clock_reset = license_sub.add_parser(
        "clock-reset",
        help="Give back licence time lost when time sync corrected a fast clock (superadmin, audited)",
    )
    clock_reset.add_argument("--reason", required=True, help="why (8+ characters, kept in Admin changes)")
    clock_reset.add_argument("--confirm", action="store_true", help="really reset (otherwise only shows the time)")

    p_sku = sub.add_parser("sku", help="SKU capacity pack (read-only; no apply)")
    sku_sub = p_sku.add_subparsers(dest="sku_cmd", required=True)
    sku_sub.add_parser(
        "show",
        help="alias for show sku — never --apply --confirm",
    )

    p_run = sub.add_parser(
        "run",
        help="ff_4 slim: run a static YAML runbook with one audit row (--confirm; not arbitrary shell)",
    )
    p_run.add_argument("name", help="Runbook name from config/runbooks/*.yaml")
    p_run.add_argument("--confirm", action="store_true", help="required safety confirmation")

    p_cache = sub.add_parser("cache", help="Break-glass Redis cache operations")
    cache_sub = p_cache.add_subparsers(dest="cache_cmd", required=True)
    flush = cache_sub.add_parser("flush-tenant", help="Drop policy/category/DLP caches for one tenant")
    flush.add_argument("tenant_id")

    p_rules = sub.add_parser("rules", help="DLP custom rule validation")
    rules_sub = p_rules.add_subparsers(dest="rules_cmd", required=True)
    compile_check = rules_sub.add_parser("compile-check", help="Compile regex and run ReDoS safety checks")
    compile_check.add_argument("regex_pattern")
    compile_check.add_argument("--timeout-ms", type=float, default=50.0)

    sub.add_parser("swg-shell", help="Break-glass system shell (superadmin + shell gate)")
    return parser


def execute(args: argparse.Namespace) -> int:
    if args.command == "show":
        if args.show_cmd == "health":
            return cmd_show_health(args)
        if args.show_cmd == "certs":
            return cmd_show_certs(args)
        if args.show_cmd == "notifications":
            return cmd_show_notifications(args)
        if args.show_cmd == "license":
            return cmd_show_license(args)
        if args.show_cmd == "ssh":
            return cmd_show_ssh(args)
        if args.show_cmd == "admin-ui":
            return cmd_show_admin_ui(args)
        if args.show_cmd == "endpoints":
            return cmd_show_endpoints(args)
        if args.show_cmd == "dlp":
            if args.show_dlp_cmd == "policy":
                return cmd_show_dlp_policy(args)
            if args.show_dlp_cmd == "fingerprints":
                return cmd_show_dlp_fingerprints(args)
            if args.show_dlp_cmd == "exceptions":
                return cmd_show_dlp_exceptions(args)
            if args.show_dlp_cmd == "queue":
                return cmd_show_dlp_queue(args)
        if args.show_cmd == "scan":
            return cmd_show_scan(args)
        if args.show_cmd == "dns":
            if args.show_dns_cmd == "status":
                return cmd_show_dns_status(args)
            if args.show_dns_cmd == "blocks":
                return cmd_show_dns_blocks(args)
        if args.show_cmd == "intel":
            if args.show_intel_cmd in ("status", "feeds"):
                if args.show_intel_cmd == "feeds":
                    args.freshness = True
                return cmd_show_intel_status(args)
        if args.show_cmd == "phish":
            return cmd_show_phish(args)
        if args.show_cmd == "shadow-it":
            return cmd_show_shadow_it(args)
        if args.show_cmd == "email":
            return cmd_show_email(args)
        if args.show_cmd == "webhooks":
            return cmd_show_webhooks(args)
        if args.show_cmd == "mail-pack":
            return cmd_show_mail_pack(args)
        if args.show_cmd == "urlvet-pack":
            return cmd_show_urlvet_pack(args)
        if args.show_cmd == "compliance":
            return cmd_show_compliance(args)
        if args.show_cmd == "cases":
            return cmd_show_cases(args)
        if args.show_cmd == "ztna":
            return cmd_show_ztna(args)
        if args.show_cmd == "casb":
            return cmd_show_casb(args)
        if args.show_cmd == "opa":
            return cmd_show_opa(args)
        if args.show_cmd == "packs":
            return cmd_show_packs(args)
        if args.show_cmd == "audit-bundle":
            return cmd_show_audit_bundle(args)
        if args.show_cmd == "sites":
            return cmd_show_sites(args)
        if args.show_cmd == "honesty":
            return cmd_show_honesty(args)
        if args.show_cmd == "preflight":
            return cmd_show_preflight(args)
        if args.show_cmd == "siem":
            return cmd_show_siem(args)
        if args.show_cmd == "rbi":
            return cmd_show_rbi(args)
        if args.show_cmd == "sku":
            return cmd_show_sku(args)
        if args.show_cmd == "audit":
            return cmd_show_audit(args)
        if args.show_cmd == "identity":
            if args.show_identity_cmd == "ldap":
                return cmd_show_identity_ldap(args)
            if args.show_identity_cmd == "computers":
                return cmd_show_identity_computers(args)
            if args.show_identity_cmd == "team-rules":
                return cmd_show_identity_team_rules(args)
        if args.show_cmd == "runbooks":
            return cmd_show_runbooks(args)
        if args.show_cmd == "runbook-runs":
            return cmd_show_runbook_runs(args)
        if args.show_cmd == "system-health":
            return cmd_show_system_health(args)
        if args.show_cmd == "health-details":
            return cmd_show_health_details(args)
        if args.show_cmd == "leader":
            return cmd_show_leader(args)
        if args.show_cmd == "sessions":
            return cmd_show_sessions(args)
        if args.show_cmd == "running-config":
            return cmd_show_running_config(args)
        if args.show_cmd == "blocklist":
            return cmd_show_blocklist(args)
        if args.show_cmd == "whitelist":
            return cmd_show_whitelist(args)
        if args.show_cmd == "appeals":
            return cmd_show_appeals(args)
        if args.show_cmd == "network":
            if args.show_network_cmd == "status":
                return cmd_show_network_status(args)
            if args.show_network_cmd == "interfaces":
                return cmd_show_network_interfaces(args)
            if args.show_network_cmd == "dns":
                return cmd_show_network_dns(args)
            if args.show_network_cmd == "client-gateway":
                return cmd_show_network_client_gateway(args)
            if args.show_network_cmd == "isolation":
                return cmd_show_network_isolation(args)
            if args.show_network_cmd == "internet-check":
                return _json_call_with_roles("GET", "/admin/network/internet-check", roles="superadmin")
        if args.show_cmd == "resources":
            if args.show_resources_cmd == "logs":
                return cmd_show_resources_logs(args)
        if args.show_cmd == "logs":
            if args.show_logs_cmd == "query":
                return cmd_logs_query(args)
            if args.show_logs_cmd == "services":
                return cmd_logs_services(args)
    if args.command == "monitoring" and args.monitoring_cmd == "own":
        return cmd_monitoring_own(args)
    if args.command == "logs":
        if args.logs_cmd == "query":
            return cmd_logs_query(args)
        if args.logs_cmd == "services":
            return cmd_logs_services(args)
        if args.logs_cmd == "export":
            return cmd_logs_export(args)
        if args.logs_cmd == "purge":
            return cmd_logs_purge(args)
        if args.logs_cmd == "delete":
            return cmd_logs_delete(args)
    if args.command == "backup":
        if args.backup_cmd == "create":
            return cmd_backup_create(args)
        if args.backup_cmd == "list":
            return cmd_backup_list(args)
        if args.backup_cmd == "restore":
            return cmd_backup_restore(args)
        if args.backup_cmd == "download":
            return cmd_backup_download(args)
    if args.command == "configure":
        if args.configure_cmd == "identity":
            if args.identity_cmd == "ldap-test":
                return cmd_configure_identity_ldap_test(args)
            if args.identity_cmd == "login-smoke":
                return cmd_configure_identity_login_smoke(args)
            if args.identity_cmd == "team-rule":
                return cmd_configure_identity_team_rule(args)
        if args.configure_cmd == "phish":
            if args.phish_cmd == "check":
                return cmd_configure_phish_check(args)
        if args.configure_cmd == "shadow-it":
            return cmd_configure_shadow_it(args)
        if args.configure_cmd == "email":
            return cmd_configure_email(args)
        if args.configure_cmd == "webhooks":
            return cmd_configure_webhooks(args)
        if args.configure_cmd == "pack":
            return cmd_configure_pack(args)
        if args.configure_cmd == "compliance":
            return cmd_configure_compliance(args)
        if args.configure_cmd == "dlp":
            if args.configure_dlp_cmd == "queue":
                return cmd_configure_dlp_queue(args)
        if args.configure_cmd == "blocklist":
            return cmd_configure_blocklist(args)
        if args.configure_cmd == "whitelist":
            return cmd_configure_whitelist(args)
        if args.configure_cmd == "network":
            return cmd_configure_network(args)
        if args.configure_cmd == "appeal":
            return cmd_configure_appeal(args)
        if args.configure_cmd == "dns":
            return cmd_configure_dns(args)
        if args.configure_cmd == "intel":
            return cmd_configure_intel(args)
        if args.configure_cmd == "cases":
            return cmd_configure_cases(args)
        if args.configure_cmd == "siem":
            return cmd_configure_siem(args)
        if args.configure_cmd == "ztna":
            return cmd_configure_ztna(args)
        if args.configure_cmd == "casb":
            return cmd_configure_casb(args)
        if args.configure_cmd == "opa":
            return cmd_configure_opa(args)
        if args.configure_cmd == "packs":
            return cmd_configure_packs(args)
        if args.configure_cmd == "policy":
            return cmd_configure_policy(args)
        if args.configure_cmd == "audit-bundle":
            return cmd_configure_audit_bundle(args)
        if args.configure_cmd == "client-gateway":
            return cmd_configure_client_gateway(args)
        if args.configure_cmd == "admin-ui":
            if args.admin_ui_cmd == "scheme":
                return cmd_configure_admin_ui_scheme(args)
            if args.admin_ui_cmd == "hatch":
                return cmd_configure_admin_ui_hatch(args)
        if args.configure_cmd == "ssh":
            if args.ssh_cmd == "mode":
                return cmd_configure_ssh_mode(args)
        if args.configure_cmd == "certs":
            if args.certs_cmd == "leaf-rotate":
                return cmd_configure_certs_leaf_rotate(args)
            if args.certs_cmd == "ca-start":
                return cmd_configure_certs_ca_start(args)
            if args.certs_cmd == "ca-confirm":
                return cmd_configure_certs_ca_confirm(args)
            if args.certs_cmd == "ca-abort":
                return cmd_configure_certs_ca_abort(args)
    if args.command == "policy":
        if args.policy_cmd == "whitelist-download":
            return cmd_policy_whitelist_download(args)
        if args.policy_cmd == "blocklist-download":
            return cmd_policy_blocklist_download(args)
        if args.policy_cmd == "tranco-download":
            return cmd_policy_tranco_download(args)
        if args.policy_cmd == "whitelist-tranco-refresh":
            return cmd_policy_whitelist_tranco_refresh(args)
        if args.policy_cmd == "whitelist-upload":
            return cmd_policy_whitelist_upload(args)
        if args.policy_cmd == "blocklist-upload":
            return cmd_policy_blocklist_upload(args)
        if args.policy_cmd == "blocklist-feed-refresh":
            return cmd_policy_blocklist_feed_refresh(args)
        if args.policy_cmd == "blocklist-tranco-refresh":
            return cmd_policy_blocklist_tranco_refresh(args)
    if args.command == "models":
        if args.models_cmd == "show-status":
            return cmd_models_show_status(args)
        if args.models_cmd == "fetch-heavy":
            return cmd_models_fetch_heavy(args)
        if args.models_cmd == "fetch-edge":
            return cmd_models_fetch_edge(args)
        if args.models_cmd == "retrain-edge-ai":
            return cmd_models_fetch_edge(args)
        if args.models_cmd == "download":
            return cmd_models_download(args)
        if args.models_cmd == "upload":
            return cmd_models_upload(args)
        if args.models_cmd == "reload":
            return cmd_models_reload(args)
    if args.command == "retrain":
        if args.retrain_cmd == "edge-ai":
            return cmd_models_fetch_edge(args)
    if args.command == "license" and args.license_cmd == "rotate-keys":
        return cmd_license_rotate_keys(args)
    if args.command == "license" and args.license_cmd == "clock-reset":
        return cmd_license_clock_reset(args)
    if args.command == "sku" and args.sku_cmd == "show":
        return cmd_show_sku(args)
    if args.command == "cache" and args.cache_cmd == "flush-tenant":
        return cmd_cache_flush_tenant(args)
    if args.command == "rules" and args.rules_cmd == "compile-check":
        return cmd_rules_compile_check(args)
    if args.command == "run":
        return cmd_run_runbook(args)
    if args.command == "run":
        return cmd_run_runbook(args)
    if args.command == "swg-shell":
        return cmd_swg_shell(args)

    print("error: unsupported command", file=sys.stderr)
    return 2


def _apply_globals_from_args(args: argparse.Namespace) -> None:
    global REDIS_CONTAINER, SIDECAR_BASE, JWT_ROLES, JOB_POLL_INTERVAL, JOB_POLL_TIMEOUT
    REDIS_CONTAINER = (args.redis_container or REDIS_CONTAINER).strip() or REDIS_CONTAINER
    SIDECAR_BASE = (args.base_url or SIDECAR_BASE).strip().rstrip("/") or SIDECAR_BASE
    JWT_ROLES = _normalize_roles_csv(args.roles if args.roles is not None else JWT_ROLES)
    JOB_POLL_INTERVAL = max(0.2, float(args.poll_interval))
    JOB_POLL_TIMEOUT = max(1.0, float(args.poll_timeout))


def dispatch_argv(argv: list[str], *, interactive: bool = False) -> int:
    parser = build_parser(interactive=interactive)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code)

    _apply_globals_from_args(args)

    if not getattr(args, "command", None):
        parser.print_help()
        return 2

    try:
        return execute(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130


def _repl_login(*, oidc: bool = True) -> int:
    global _REPL_BEARER
    if oidc:
        try:
            access, expires = cli_support.oidc_device_login()
            _REPL_BEARER = access
            cli_support.save_cached_token(access, JWT_ROLES, ttl_seconds=expires)
            print("OIDC login OK (token cached in ~/.swg/token)")
            return 0
        except RuntimeError as exc:
            print(f"OIDC unavailable: {exc}", file=sys.stderr)
            print("Falling back to local JWT mint…", file=sys.stderr)
    token = _admin_jwt()
    if not token:
        print("error: local JWT mint failed", file=sys.stderr)
        return 1
    _REPL_BEARER = token
    _cache_minted_token(token)
    print("Local admin JWT cached in ~/.swg/token")
    return 0


def _repl_logout() -> None:
    global _REPL_BEARER
    _REPL_BEARER = ""
    cli_support.clear_cached_token()
    print("Session token cleared.")


def _interactive_repl(*, ssh_session: bool = False) -> int:
    host = os.uname().nodename
    user = os.getenv("USER") or JWT_SUB
    print(f"AI-SWG Operator CLI ({host})")
    print(f"Sidecar: {SIDECAR_BASE}")
    if ssh_session:
        print("Type 'help', 'login', 'configure terminal', 'swg-shell', 'exit' to disconnect.")
    else:
        print("Interactive mode. Type 'help'; 'exit' to quit.")
    cached, _ = cli_support.load_cached_token()
    if cached:
        global _REPL_BEARER
        _REPL_BEARER = cached
        print("Using cached token from ~/.swg/token")

    config_mode = False

    def _on_idle() -> None:
        print("\nSession idle timeout — exiting.")
        raise SystemExit(0)

    while True:
        prompt = "swg-admin(config)# " if config_mode else "swg-admin> "
        try:
            line = cli_support.read_line(
                prompt,
                idle_seconds=cli_support.IDLE_TIMEOUT_SECONDS,
                on_idle=_on_idle,
            )
        except SystemExit:
            return 0
        except EOFError:
            print()
            return 0
        except KeyboardInterrupt:
            print()
            continue

        if line is None:
            print()
            return 0
        line = line.strip()
        if not line:
            continue

        cli_support.audit_log(user, line)

        if line in {"exit", "quit", "logout"} and not config_mode:
            return 0
        if config_mode and line in {"exit", "end", "quit"}:
            config_mode = False
            print("Exit configuration mode.")
            continue
        if line in {"help", "?"}:
            if config_mode:
                print(
                    "configure blocklist add|remove DOMAIN\n"
                    "configure whitelist add|remove DOMAIN\n"
                    "configure network apply|confirm|rollback|desired|isolation --mode isolated|linked\n"
                    "configure ssh mode --mode off|readonly|breakglass [--hours N]\n"
                    "configure admin-ui scheme --scheme https --confirm\n"
                    "configure admin-ui hatch --hours N\n"
                    "configure certs leaf-rotate | ca-start --common-name CN | ca-confirm --confirm | ca-abort\n"
                    "exit  — leave configuration mode"
                )
            else:
                print(
                    "show health | certs | license | ssh | admin-ui | endpoints | dlp policy\n"
                    "show identity ldap | identity computers | rbi | audit [--verify] | sku\n"
                    "configure identity ldap-test (password via env/prompt)\n"
                    "show sessions | running-config | network status | network isolation\n"
                    "configure terminal  — enter config mode\n"
                    "configure blocklist add DOMAIN | backup create\n"
                    "policy whitelist-download | login | logout\n"
                    "swg-shell  — system bash (password); swg-cli to return\n"
                    "exit       — leave CLI"
                )
            continue
        if line == "configure terminal" or line == "configure":
            config_mode = True
            print("Enter configuration commands (exit to leave).")
            continue
        if line == "login":
            _repl_login(oidc=True)
            continue
        if line == "logout":
            _repl_logout()
            continue
        if line.split()[0] == "swg-shell":
            rc = cmd_swg_shell(argparse.Namespace())
            cli_support.audit_log(user, "swg-shell", rc=rc)
            continue

        if config_mode and not line.startswith("configure "):
            line = f"configure {line}"

        try:
            argv = shlex.split(line)
        except ValueError as exc:
            print(f"parse error: {exc}", file=sys.stderr)
            continue

        rc = dispatch_argv(argv, interactive=True)
        cli_support.audit_log(user, line, rc=rc)
        if rc == 130:
            return rc


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if "--interactive" in raw_argv or "-i" in raw_argv or "--ssh-session" in raw_argv:
        parser = build_parser(interactive=True)
        try:
            args = parser.parse_args(raw_argv)
        except SystemExit as exc:
            return int(exc.code)
        _apply_globals_from_args(args)
        return _interactive_repl(ssh_session=bool(getattr(args, "ssh_session", False)))
    return dispatch_argv(raw_argv, interactive=False)


if __name__ == "__main__":
    raise SystemExit(main())
