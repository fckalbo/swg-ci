"""Phase 2 CLI helpers: token cache, audit log, OIDC device login, REPL input."""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

SWG_DIR = Path.home() / ".swg"
TOKEN_FILE = SWG_DIR / "token"
AUDIT_FILE = Path(os.getenv("SWG_CLI_AUDIT_LOG", "/var/log/swg-cli.log"))
TOKEN_TTL_SECONDS = int(os.getenv("SWG_CLI_TOKEN_TTL", str(8 * 3600)))
IDLE_TIMEOUT_SECONDS = int(os.getenv("SWG_CLI_IDLE_TIMEOUT", str(15 * 60)))
OIDC_ISSUER = os.getenv("SWG_OIDC_ISSUER", os.getenv("OIDC_ISSUER_URL", "http://127.0.0.1:8090/realms/ai-swg")).rstrip("/")
OIDC_CLIENT_ID = os.getenv("SWG_OIDC_CLIENT_ID", os.getenv("OIDC_CLIENT_ID", "admin-ui"))

EXEC_COMMANDS = (
    "show",
    "configure",
    "logs",
    "backup",
    "policy",
    "models",
    "license",
    "cache",
    "rules",
    "login",
    "logout",
    "swg-shell",
    "help",
    "?",
    "exit",
    "quit",
    "logout",
)
CONFIG_COMMANDS = ("blocklist", "whitelist", "network", "dns", "appeal")


def ensure_swg_dir() -> None:
    SWG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)


def audit_log(user: str, command: str, *, rc: int | None = None) -> None:
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    line = f"{ts}\tuser={user}\tcmd={command}"
    if rc is not None:
        line += f"\trc={rc}"
    line += "\n"
    try:
        AUDIT_FILE.parent.mkdir(parents=True, exist_ok=True)
        with AUDIT_FILE.open("a", encoding="utf-8") as fh:
            fh.write(line)
    except OSError:
        ensure_swg_dir()
        fallback = SWG_DIR / "cli-audit.log"
        with fallback.open("a", encoding="utf-8") as fh:
            fh.write(line)


def load_cached_token() -> tuple[str, str]:
    """Return (token, roles_csv) or ('', '') when missing/expired."""
    if not TOKEN_FILE.is_file():
        return "", ""
    try:
        data = json.loads(TOKEN_FILE.read_text(encoding="utf-8"))
        exp = float(data.get("expires_at") or 0)
        tok = str(data.get("token") or "").strip()
        roles = str(data.get("roles") or "").strip()
        if tok and exp > time.time():
            return tok, roles
    except (json.JSONDecodeError, OSError, TypeError, ValueError):
        pass
    return "", ""


def save_cached_token(token: str, roles: str, ttl_seconds: int | None = None) -> None:
    ensure_swg_dir()
    ttl = TOKEN_TTL_SECONDS if ttl_seconds is None else ttl_seconds
    payload = {
        "token": token,
        "roles": roles,
        "expires_at": time.time() + max(60, ttl),
        "saved_at": time.time(),
    }
    TOKEN_FILE.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    TOKEN_FILE.chmod(0o600)


def clear_cached_token() -> None:
    if TOKEN_FILE.is_file():
        TOKEN_FILE.unlink(missing_ok=True)


def _http_form(url: str, fields: dict[str, str], timeout: float = 30.0) -> dict:
    body = urllib.parse.urlencode(fields).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def oidc_device_login() -> tuple[str, int]:
    """
    Keycloak OAuth2 device flow. Returns (access_token, expires_in) or raises RuntimeError.
    Falls back with clear message when device endpoint unavailable.
    """
    device_url = f"{OIDC_ISSUER}/protocol/openid-connect/auth/device"
    token_url = f"{OIDC_ISSUER}/protocol/openid-connect/token"
    try:
        dev = _http_form(device_url, {"client_id": OIDC_CLIENT_ID, "scope": "openid profile email"})
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:200]
        raise RuntimeError(f"OIDC device authorize failed ({exc.code}): {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"OIDC issuer unreachable at {OIDC_ISSUER}: {exc}") from exc

    verification = dev.get("verification_uri_complete") or dev.get("verification_uri") or ""
    user_code = dev.get("user_code") or ""
    device_code = dev.get("device_code") or ""
    interval = max(2, int(dev.get("interval") or 5))
    expires_in = int(dev.get("expires_in") or 600)

    print(f"Open: {verification}")
    if user_code:
        print(f"Code: {user_code}")
    print("Waiting for browser login…")

    deadline = time.time() + expires_in
    while time.time() < deadline:
        time.sleep(interval)
        try:
            tok = _http_form(
                token_url,
                {
                    "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                    "device_code": device_code,
                    "client_id": OIDC_CLIENT_ID,
                },
            )
        except urllib.error.HTTPError as exc:
            try:
                err = json.loads(exc.read().decode("utf-8"))
            except json.JSONDecodeError:
                err = {}
            if err.get("error") == "authorization_pending":
                continue
            if err.get("error") == "slow_down":
                interval += 2
                continue
            raise RuntimeError(f"OIDC token poll failed: {err}") from exc
        access = str(tok.get("access_token") or "").strip()
        if not access:
            raise RuntimeError("OIDC token response missing access_token")
        return access, int(tok.get("expires_in") or TOKEN_TTL_SECONDS)
    raise RuntimeError("OIDC device login timed out")


def repl_commands() -> list[str]:
    base = [
        "show health",
        "show notifications",
        "show health-details",
        "show system-health",
        "show sessions",
        "show running-config",
        "show resources logs",
        "show blocklist",
        "show whitelist",
        "show network status",
        "configure terminal",
        "configure blocklist add",
        "configure blocklist remove",
        "configure appeal approve",
        "configure dns",
        "backup create",
        "backup list",
        "policy whitelist-download",
        "policy blocklist-download",
        "policy blocklist-feed-refresh",
        "models show-status",
        "models download edge_ai",
        "login",
        "logout",
        "swg-shell",
        "help",
        "exit",
    ]
    return base


def read_line(prompt: str, *, idle_seconds: float, on_idle: Callable[[], None]) -> str | None:
    """Read one REPL line; enforce idle timeout. Returns None on EOF."""
    try:
        from prompt_toolkit import PromptSession
        from prompt_toolkit.completion import WordCompleter

        session = PromptSession(completer=WordCompleter(repl_commands(), ignore_case=True))
        try:
            return session.prompt(prompt, timeout=idle_seconds)
        except SystemExit:
            raise
        except BaseException:
            on_idle()
            raise SystemExit(0) from None
    except ImportError:
        pass

    # Fallback: basic input without completion (idle via select on stdin if tty)
    if sys.stdin.isatty():
        import select

        ready, _, _ = select.select([sys.stdin], [], [], idle_seconds)
        if not ready:
            on_idle()
            raise SystemExit(0)
        return sys.stdin.readline().rstrip("\n")
    try:
        return input(prompt)
    except EOFError:
        return None
