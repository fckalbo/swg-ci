"""Admin UI scheme + HTTP hatch (management :8080/:8443). Apply via runtime.env, not a silent nginx rewrite."""

from __future__ import annotations

import json
import logging
import os
import socket
import ssl
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

STATE_DIR = Path(os.getenv("SWG_HOST_AGENT_STATE_DIR", "/var/lib/ai-swg/host-agent"))
STATE_FILE = STATE_DIR / "admin_ui_scheme.json"
AUDIT_LOG = Path(os.getenv("SWG_ADMIN_UI_AUDIT_LOG", "/var/log/ai-swg/admin-ui-scheme.log"))
DEFAULT_APPLY = os.getenv(
    "AMASTAN_ADMIN_UI_APPLY_CMD",
    "/home/swg/swg-project/scripts/appliance/apply-admin-ui-scheme.sh",
)
CERT_PATH = Path(
    os.getenv(
        "ADMIN_UI_CERT_PATH",
        "/home/swg/swg-project/certs/admin-ui/admin-ui.crt",
    )
)
HATCH_MIN_HOURS = 0.25
HATCH_MAX_HOURS = 24.0
HTTPS_PORT = 8443
HTTP_PORT = 8080


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _now_iso() -> str:
    return _now().isoformat().replace("+00:00", "Z")


def _audit(msg: str) -> None:
    try:
        AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
        with AUDIT_LOG.open("a", encoding="utf-8") as fh:
            fh.write(f"{_now_iso()} {msg}\n")
    except OSError:
        logger.warning("admin-ui scheme audit write failed", exc_info=True)


def _read_state() -> dict[str, Any]:
    if not STATE_FILE.is_file():
        return {}
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _write_state(doc: dict[str, Any]) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    tmp.replace(STATE_FILE)


def _runtime_env_files() -> list[Path]:
    forced = os.getenv("AMASTAN_RUNTIME_ENV_FORCE")
    if forced:
        return [Path(forced)]
    root = Path(os.getenv("AMASTAN_ROOT", os.getenv("REMOTE_DIR", "/home/swg/swg-project")))
    return [
        Path("/etc/amastan/runtime.env"),
        root / "config" / "dynamic" / "runtime.env",
        root / ".env",
    ]


def _read_public_key(key: str) -> str:
    env_val = (os.getenv(key) or "").strip()
    if env_val:
        return env_val
    for path in _runtime_env_files():
        if not path.is_file():
            continue
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or "=" not in stripped:
                    continue
                name, _, raw = stripped.partition("=")
                if name.strip() != key:
                    continue
                value = raw.split("#", 1)[0].strip().strip("'\"")
                if value:
                    return value
        except OSError:
            continue
    return ""


def _parse_iso(value: str | None) -> datetime | None:
    raw = (value or "").strip()
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def _hatch_active(expires_at: str | None) -> bool:
    exp = _parse_iso(expires_at)
    if exp is None:
        return False
    return exp.timestamp() > time.time()


def _mgmt_host() -> str:
    fqdn = _read_public_key("SWG_ADMIN_FQDN")
    if fqdn:
        return fqdn
    return _read_public_key("SWG_MGMT_IP")


def _saved_scheme() -> str:
    value = (_read_public_key("ADMIN_UI_SCHEME") or "").strip().lower()
    if value in {"http", "https"}:
        return value
    default = (_read_public_key("AMASTAN_ADMIN_UI_SCHEME_DEFAULT") or "").strip().lower()
    if default in {"http", "https"}:
        return default
    return "https"


def probe_https_serving(host: str | None = None, timeout: float = 3.0) -> bool:
    """True when management :8443 answers TLS. Not a trust-all UI toggle."""
    target = (host or _mgmt_host()).strip()
    if not target:
        return False
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((target, HTTPS_PORT), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=target) as tls:
                tls.do_handshake()
                return True
    except OSError:
        return False


def _cert_readiness() -> dict[str, Any]:
    path = Path(os.getenv("ADMIN_UI_CERT_PATH", str(CERT_PATH)))
    marker = path.parent / ".admin-ui-cert-source"
    source = "missing"
    if marker.is_file():
        try:
            raw = marker.read_text(encoding="utf-8").strip().lower()
            if raw in {"ca-issued", "imported"}:
                source = raw
        except OSError:
            source = "ca-issued"
    elif path.is_file():
        source = "ca-issued"
    if not path.is_file():
        return {
            "present": False,
            "days_left": None,
            "source": "missing",
            "health": "missing",
            "path": str(path),
        }
    days_left: float | None = None
    try:
        proc = subprocess.run(
            ["openssl", "x509", "-enddate", "-noout", "-in", str(path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        line = (proc.stdout or "").strip()
        if line.startswith("notAfter=") and proc.returncode == 0:
            stamp = line.split("=", 1)[1].strip()
            expiry = datetime.strptime(stamp, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (expiry - _now()).total_seconds() / 86400.0
    except (OSError, ValueError, subprocess.TimeoutExpired):
        days_left = None
    health = "unknown"
    if days_left is None:
        health = "present"
    elif days_left > 30:
        health = "healthy"
    else:
        health = "approaching_expiry"
    return {
        "present": True,
        "days_left": None if days_left is None else round(days_left, 1),
        "source": source,
        "health": health,
        "path": str(path),
    }


def _run_apply(scheme: str, hatch_until: str | None) -> None:
    cmd_raw = (os.getenv("AMASTAN_ADMIN_UI_APPLY_CMD") or DEFAULT_APPLY).strip()
    if not cmd_raw:
        raise RuntimeError("AMASTAN_ADMIN_UI_APPLY_CMD is empty")
    args = [cmd_raw, "--scheme", scheme]
    if hatch_until:
        args.extend(["--hatch-until", hatch_until])
    else:
        args.append("--clear-hatch")
    if (os.getenv("AMASTAN_ADMIN_UI_SKIP_COMPOSE") or "").strip() in {"1", "true", "yes"}:
        args.append("--skip-compose")
    timeout = float(os.getenv("AMASTAN_ADMIN_UI_APPLY_TIMEOUT", "120"))
    try:
        proc = subprocess.run(args, capture_output=True, text=True, check=False, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Admin UI scheme apply timed out") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "apply failed").strip()[:400]
        raise RuntimeError(detail or f"apply exited {proc.returncode}")


def _http_mode(scheme: str, hatch_until: str | None) -> str:
    if scheme != "https":
        return "login"
    if _hatch_active(hatch_until):
        return "hatch"
    return "redirect_308"


def get_status(*, restore_expired_hatch: bool = True) -> dict[str, Any]:
    doc = _read_state()
    scheme = str(doc.get("scheme") or _saved_scheme()).lower()
    if scheme not in {"http", "https"}:
        scheme = _saved_scheme()
    hatch_until = doc.get("hatch_expires_at") or _read_public_key("ADMIN_UI_HTTP_HATCH_UNTIL") or None
    if isinstance(hatch_until, str):
        hatch_until = hatch_until.strip() or None
    if restore_expired_hatch and scheme == "https" and hatch_until and not _hatch_active(hatch_until):
        try:
            _run_apply("https", None)
            hatch_until = None
            doc = {
                "scheme": "https",
                "hatch_expires_at": None,
                "updated_at": _now_iso(),
            }
            _write_state(doc)
            _audit("hatch expired -> https-only (308 on :8080)")
        except (RuntimeError, subprocess.TimeoutExpired, OSError) as exc:
            logger.warning("hatch expiry restore failed: %s", exc)
    host = _mgmt_host()
    https_serving = probe_https_serving(host) if host else False
    http_mode = _http_mode(scheme, hatch_until if _hatch_active(hatch_until) else None)
    https_url = f"https://{host}:{HTTPS_PORT}/" if host else ""
    http_url = f"http://{host}:{HTTP_PORT}/" if host else ""
    return {
        "scheme": scheme,
        "https_serving": https_serving,
        "https_url": https_url,
        "http_url": http_url,
        "http_mode": http_mode,
        "hatch_expires_at": hatch_until if _hatch_active(hatch_until) else None,
        "hatch_hours_min": HATCH_MIN_HOURS,
        "hatch_hours_max": HATCH_MAX_HOURS,
        "cert": _cert_readiness(),
        "updated_at": doc.get("updated_at"),
        "apply_via": "runtime.env / apply-admin-ui-scheme.sh",
    }


def set_scheme(
    *,
    scheme: str | None = None,
    hatch_hours: float | None = None,
    confirm: bool = False,
) -> dict[str, Any]:
    current = get_status(restore_expired_hatch=False)
    wanted = (scheme or "").strip().lower() or None
    if wanted is not None and wanted not in {"http", "https"}:
        raise ValueError("scheme must be http or https")
    if wanted == "http":
        raise ValueError("HTTP is a timed hatch, not a permanent Admin UI scheme; set hatch_hours")
    if hatch_hours is not None:
        hours = float(hatch_hours)
        if hours < HATCH_MIN_HOURS or hours > HATCH_MAX_HOURS:
            raise ValueError(f"hatch_hours must be between {HATCH_MIN_HOURS} and {HATCH_MAX_HOURS}")
        hatch_hours = hours

    target_scheme = wanted or current["scheme"]
    if target_scheme not in {"http", "https"}:
        target_scheme = "https"

    opening_hatch = hatch_hours is not None
    flipping_to_https = wanted == "https" and current["scheme"] != "https"

    if flipping_to_https and not confirm:
        raise ValueError("confirm=true is required to switch the Admin UI to HTTPS (this is a deploy)")
    if opening_hatch:
        if wanted == "https":
            target_scheme = "https"
        elif current["scheme"] != "https":
            raise ValueError("HTTP hatch requires Admin UI HTTPS; set scheme=https first")
        else:
            target_scheme = "https"

    hatch_until: str | None = None
    if opening_hatch:
        exp = _now() + timedelta(hours=float(hatch_hours))
        hatch_until = exp.isoformat().replace("+00:00", "Z")
    elif wanted == "https":
        hatch_until = None
    else:
        hatch_until = current.get("hatch_expires_at")
        if not _hatch_active(hatch_until):
            hatch_until = None

    previous_scheme = current["scheme"]
    _run_apply(target_scheme, hatch_until)
    _write_state(
        {
            "scheme": target_scheme,
            "hatch_expires_at": hatch_until,
            "updated_at": _now_iso(),
        }
    )
    _audit(
        f"set scheme={target_scheme} hatch_until={hatch_until or '-'} "
        f"previous={previous_scheme} confirm={confirm}"
    )

    status = get_status(restore_expired_hatch=False)
    if flipping_to_https and not status.get("https_serving"):
        try:
            _run_apply(previous_scheme, None)
            _write_state(
                {
                    "scheme": previous_scheme,
                    "hatch_expires_at": None,
                    "updated_at": _now_iso(),
                }
            )
            _audit(f"https not serving; restored scheme={previous_scheme}")
        except (RuntimeError, subprocess.TimeoutExpired, OSError) as exc:
            logger.warning("https rollback failed: %s", exc)
        restored = get_status(restore_expired_hatch=False)
        restored["ok"] = False
        restored["error"] = (
            "HTTPS is not serving on management :8443; left the Admin UI on HTTP. "
            "Check the Pilot CA leaf, then retry."
        )
        return restored
    status["ok"] = True
    return status
