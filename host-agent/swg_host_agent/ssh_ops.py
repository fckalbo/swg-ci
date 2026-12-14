"""SSH mode (off / readonly / breakglass) and operator password rotate."""

from __future__ import annotations

import json
import logging
import os
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

STATE_DIR = Path(os.getenv("SWG_HOST_AGENT_STATE_DIR", "/var/lib/ai-swg/host-agent"))
SSH_STATE_FILE = STATE_DIR / "ssh_mode.json"
FORCE_CMD = Path(
    os.getenv(
        "SWG_SSH_FORCE_COMMAND",
        "/home/swg/swg-project/scripts/ops/ssh-appliance-force-command.sh",
    )
)
OPERATOR_USER = os.getenv("SWG_OPERATOR_USER", "swg")
AUDIT_LOG = Path(os.getenv("SWG_SSH_AUDIT_LOG", "/var/log/ai-swg/ssh-mode.log"))

VALID_MODES = frozenset({"off", "readonly", "breakglass"})


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _audit(msg: str) -> None:
    try:
        AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
        with AUDIT_LOG.open("a", encoding="utf-8") as fh:
            fh.write(f"{_now_iso()} {msg}\n")
    except OSError:
        logger.warning("ssh audit write failed", exc_info=True)


def _read_state() -> dict[str, Any]:
    if not SSH_STATE_FILE.is_file():
        return {"mode": "readonly", "breakglass_expires_at": None, "updated_at": None}
    try:
        return json.loads(SSH_STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"mode": "readonly", "breakglass_expires_at": None, "updated_at": None}


def _write_state(doc: dict[str, Any]) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = SSH_STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    tmp.replace(SSH_STATE_FILE)


def _sshd_enabled() -> bool:
    try:
        r = subprocess.run(
            ["systemctl", "is-active", "ssh"],
            capture_output=True,
            text=True,
            check=False,
        )
        if r.returncode == 0:
            return True
        r2 = subprocess.run(
            ["systemctl", "is-active", "sshd"],
            capture_output=True,
            text=True,
            check=False,
        )
        return r2.returncode == 0
    except OSError:
        return False


def _set_sshd(active: bool) -> None:
    units = ["ssh", "sshd"]
    action = "start" if active else "stop"
    enable = "enable" if active else "disable"
    for unit in units:
        subprocess.run(["systemctl", enable, unit], check=False, capture_output=True)
        subprocess.run(["systemctl", action, unit], check=False, capture_output=True)


def _breakglass_expired(doc: dict[str, Any]) -> bool:
    exp = doc.get("breakglass_expires_at")
    if not exp:
        return True
    try:
        # Accept Z suffix
        ts = exp.replace("Z", "+00:00")
        return datetime.fromisoformat(ts).timestamp() <= time.time()
    except ValueError:
        return True


def effective_mode(doc: dict[str, Any] | None = None) -> str:
    doc = doc or _read_state()
    mode = str(doc.get("mode") or "readonly").lower()
    if mode == "breakglass" and _breakglass_expired(doc):
        doc = {**doc, "mode": "readonly", "breakglass_expires_at": None, "updated_at": _now_iso()}
        _write_state(doc)
        _audit("breakglass expired -> readonly")
        return "readonly"
    if mode not in VALID_MODES:
        return "readonly"
    return mode


def _shadow_password_field(user: str) -> str | None:
    """Return the password hash field from /etc/shadow, or None if missing."""
    try:
        with open("/etc/shadow", encoding="utf-8") as fh:
            for line in fh:
                parts = line.rstrip("\n").split(":")
                if parts and parts[0] == user:
                    return parts[1] if len(parts) > 1 else ""
    except OSError:
        logger.warning("cannot read /etc/shadow for password status", exc_info=True)
        return None
    return None


def operator_password_set() -> bool:
    """True when the operator account has a usable (non-locked, non-empty) password."""
    field = _shadow_password_field(OPERATOR_USER)
    if field is None:
        # Fail closed for UI: show current-password field if we cannot tell.
        return True
    if field == "" or field in {"*", "!", "!!"}:
        return False
    if field.startswith("!") or field.startswith("*"):
        return False
    return True


def _crypt_check(password: str, stored: str) -> bool:
    """Compare password to a shadow hash via libc crypt (yescrypt/sha512/…)."""
    try:
        import crypt  # noqa: PLC0415 — present on Ubuntu 22.04/24.04 (≤3.12)

        return crypt.crypt(password, stored) == stored
    except ModuleNotFoundError:
        pass
    except Exception:
        logger.warning("crypt module verify failed", exc_info=True)
        return False
    # Python ≥3.13 removed stdlib crypt — call libxcrypt directly.
    try:
        import ctypes

        lib = ctypes.CDLL("libcrypt.so.2", use_errno=True)
        lib.crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        lib.crypt.restype = ctypes.c_char_p
        out = lib.crypt(password.encode(), stored.encode())
        return bool(out) and out.decode() == stored
    except Exception:
        logger.warning("libcrypt verify failed", exc_info=True)
        return False


def verify_operator_password(password: str) -> bool:
    """Check password against /etc/shadow (libc crypt, including yescrypt when available)."""
    stored = _shadow_password_field(OPERATOR_USER)
    if stored is None:
        return False
    if not operator_password_set():
        return True
    password = str(password or "")
    if not password:
        return False
    return _crypt_check(password, stored)


def get_ssh_status() -> dict[str, Any]:
    doc = _read_state()
    mode = effective_mode(doc)
    doc = _read_state()
    return {
        "mode": mode,
        "breakglass_expires_at": doc.get("breakglass_expires_at"),
        "sshd_active": _sshd_enabled(),
        "force_command": str(FORCE_CMD),
        "updated_at": doc.get("updated_at"),
        "operator_user": OPERATOR_USER,
        "password_set": operator_password_set(),
    }


def set_ssh_mode(mode: str, hours: float = 2.0) -> dict[str, Any]:
    mode = str(mode or "").strip().lower()
    if mode not in VALID_MODES:
        raise ValueError(f"invalid mode: {mode}")
    doc: dict[str, Any] = {
        "mode": mode,
        "breakglass_expires_at": None,
        "updated_at": _now_iso(),
    }
    if mode == "breakglass":
        hours = max(0.25, min(float(hours or 2.0), 24.0))
        exp = time.time() + hours * 3600
        doc["breakglass_expires_at"] = (
            datetime.fromtimestamp(exp, tz=timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        _set_sshd(True)
    elif mode == "off":
        _set_sshd(False)
    else:
        _set_sshd(True)
    _write_state(doc)
    # Export mode for ForceCommand (world-readable mode file under /run)
    try:
        run_file = Path("/run/ai-swg/ssh-mode")
        run_file.parent.mkdir(parents=True, exist_ok=True)
        run_file.write_text(mode + "\n", encoding="utf-8")
        os.chmod(run_file, 0o644)
    except OSError:
        logger.warning("could not write /run/ai-swg/ssh-mode", exc_info=True)
    _audit(f"set mode={mode} expires={doc.get('breakglass_expires_at')}")
    return get_ssh_status()


def rotate_operator_password(
    password: str,
    *,
    confirm_password: str | None = None,
    current_password: str | None = None,
) -> dict[str, Any]:
    password = str(password or "")
    if len(password) < 8:
        raise ValueError("password must be at least 8 characters")
    if confirm_password is not None and str(confirm_password) != password:
        raise ValueError("password confirmation does not match")
    if operator_password_set():
        if not verify_operator_password(str(current_password or "")):
            raise ValueError("current password is incorrect")
    # chpasswd: no NOPASSWD sudoers changes
    proc = subprocess.run(
        ["chpasswd"],
        input=f"{OPERATOR_USER}:{password}\n",
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "chpasswd failed")
    _audit(f"operator password rotated for user={OPERATOR_USER}")
    return {"ok": True, "user": OPERATOR_USER, "password_set": True}
