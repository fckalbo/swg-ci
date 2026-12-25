"""W9-4: company identity provider (Keycloak brokering), host side.

The sidecar never holds a Keycloak identity-provider role (Q1 = path (a)). It sends the requested
provider here; this module stages it as a private file and runs ``amastan-priv`` with the verb and
the file path only, which runs keycloak-init (realm admin) against it:

- ``keycloak-broker-apply`` with ``req-<revision>.json`` (carries the client secret);
- ``keycloak-broker-test`` with ``test-<revision>.json`` (never a secret; refused if it has one).

The staging directory is 0700 and the file 0600 (created exclusively, never followed through a
link). The file is deleted after the run, on success and on failure. The result never carries the
secret, even when the helper echoes it.

``read_mgmt_egress_state`` reads W9-1e's ``/run/amastan/egress/mgmt-egress.json`` (the file the host
firewall writes) for the Directory health
row (W9-4 §7.2): ``ready`` is ``False`` only when that file says ``not_ready``.
"""

from __future__ import annotations

import json
import logging
import os
import re
import stat
import subprocess
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# W9-SEC1: the installed amastan-priv, never a program named by the environment (nothing set it).
_PRIV_BIN = "/usr/local/sbin/amastan-priv"
STAGING_DIR = Path("/run/amastan/keycloak-broker")
# W9-SEC1: the file amastan-host-firewall.sh writes, never a path named by the environment.
MGMT_EGRESS_STATE = Path("/run/amastan/egress/mgmt-egress.json")
# Below the sidecar's own limits (150 s / 120 s): the helper is stopped before the caller gives up.
APPLY_TIMEOUT_SECONDS = 120.0
TEST_TIMEOUT_SECONDS = 90.0

_ALIAS_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}[a-z0-9]$")
_MAX_REVISION = 10**12 - 1
_SETTINGS_KEYS = frozenset(
    {"alias", "display_name", "issuer", "authorization_url", "token_url", "jwks_url", "client_id", "client_secret"}
)
_TOP_KEYS = frozenset({"revision", "alias", "present", "enabled", "settings"})
_EGRESS_REASONS = {
    "management_plane_closed": "the management network is closed",
}
# Ruling W9-4 LITE: Lite is frozen, so company sign-in is not available there (same words and rule as
# appliance-cli/internal/stackenv/keycloak_broker.go). The Lite pack's stored argv names its pack file.
RUNTIME_ENV = Path("/etc/amastan/runtime.env")
LITE_DETAIL = "company sign-in is not available on Lite"
_LITE_PACK_FILE = "compose/packs/lite-pack.yml"


def _on_lite() -> bool:
    """True only when runtime.env's SWG_COMPOSE_CMD is the Lite pack's. Anything else (no file, no
    argv) goes on to amastan-priv, which re-checks the argv it runs."""
    try:
        text = RUNTIME_ENV.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return False
    cmd = ""
    for line in text.splitlines():
        name, sep, raw = line.strip().partition("=")
        if sep and name.strip() == "SWG_COMPOSE_CMD":
            cmd = raw.strip().strip("'\"")
    tokens = cmd.split()
    return any(a == "-f" and b == _LITE_PACK_FILE for a, b in zip(tokens, tokens[1:]))


def _check_request(req: Any, *, test: bool) -> dict[str, Any]:
    """Shape check before anything is written. keycloak-init re-validates every field."""
    if not isinstance(req, dict) or set(req) - _TOP_KEYS:
        raise ValueError("broker request has unexpected fields")
    revision = req.get("revision")
    if isinstance(revision, bool) or not isinstance(revision, int) or not 1 <= revision <= _MAX_REVISION:
        raise ValueError("broker request revision must be a positive integer")
    alias = req.get("alias")
    if not isinstance(alias, str) or not _ALIAS_RE.match(alias):
        raise ValueError("broker request alias is not valid")
    for key in ("present", "enabled"):
        if not isinstance(req.get(key), bool):
            raise ValueError(f"broker request {key} must be true or false")
    settings = req.get("settings")
    if req["present"] or settings is not None:
        if not isinstance(settings, dict) or set(settings) - _SETTINGS_KEYS:
            raise ValueError("broker request settings are not valid")
        if not all(isinstance(v, str) for v in settings.values()):
            raise ValueError("broker request settings must be text")
        if settings.get("alias", alias) != alias:
            raise ValueError("broker request alias does not match its settings")
        if test and "client_secret" in settings:
            raise ValueError("a Test request never carries the client secret")
    return req


def _secret_of(req: dict[str, Any]) -> str | None:
    settings = req.get("settings")
    if isinstance(settings, dict):
        value = settings.get("client_secret")
        return value if isinstance(value, str) and value else None
    return None


def _stage(staging_dir: Path, name: str, req: dict[str, Any]) -> Path:
    staging_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Never through a link (Lstat, as the Go agent's stageBrokerRequest): no chmod, no write.
    st = os.lstat(staging_dir)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise NotADirectoryError(f"{staging_dir} is not a real directory")
    os.chmod(staging_dir, 0o700)
    path = staging_dir / name
    try:
        path.unlink()  # a file left by a crashed run for the same revision
    except FileNotFoundError:
        pass
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(req, fh, separators=(",", ":"))
    return path


def _redact(text: str, secret: str | None) -> str:
    return text.replace(secret, "[redacted]") if secret else text


def _last_json(stdout: str) -> dict[str, Any] | None:
    for line in reversed((stdout or "").strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                doc = json.loads(line)
            except ValueError:
                continue
            if isinstance(doc, dict):
                return doc
    return None


def _run(verb: str, path: Path, *, timeout: float, secret: str | None) -> tuple[dict[str, Any] | None, str]:
    """``(summary printed by keycloak-init, plain failure detail)``."""
    try:
        proc = subprocess.run(
            [_PRIV_BIN, verb, str(path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except FileNotFoundError:
        return None, "the privileged helper (amastan-priv) is not installed"
    except subprocess.TimeoutExpired:
        return None, f"the identity service step did not finish within {int(timeout)} s"
    summary = _last_json(_redact(proc.stdout or "", secret))
    if proc.returncode != 0:
        logger.warning("%s exited %s: %s", verb, proc.returncode, _redact(proc.stderr or "", secret)[-400:])
        if summary is None:
            return None, f"the identity service step failed (exit {proc.returncode})"
    if summary is None:
        return None, "the identity service step gave no result"
    return summary, ""


def run_broker_apply(req: dict[str, Any], *, staging_dir: Path | None = None) -> dict[str, Any]:
    """Apply the full latest revision. ``{state: applied|failed, revision, detail}``."""
    _check_request(req, test=False)
    if _on_lite():
        return {"state": "failed", "revision": req["revision"], "detail": LITE_DETAIL}
    staging_dir = staging_dir or STAGING_DIR
    secret = _secret_of(req)
    revision = req["revision"]
    path = _stage(staging_dir, f"req-{revision}.json", req)
    try:
        summary, detail = _run("keycloak-broker-apply", path, timeout=APPLY_TIMEOUT_SECONDS, secret=secret)
    finally:
        path.unlink(missing_ok=True)
    if summary is None:
        return {"state": "failed", "revision": revision, "detail": detail}
    state = summary.get("state") if summary.get("state") in ("applied", "failed") else "failed"
    return {
        "state": state,
        "revision": summary.get("revision", revision),
        "detail": _redact(str(summary.get("detail") or ""), secret)[:300],
    }


def run_broker_test(req: dict[str, Any], *, staging_dir: Path | None = None) -> dict[str, Any]:
    """Run the Test in keycloak-init. ``{state: tested|failed, ok, revision, detail}``."""
    _check_request(req, test=True)
    if _on_lite():
        return {"state": "failed", "ok": False, "revision": req["revision"], "detail": LITE_DETAIL}
    staging_dir = staging_dir or STAGING_DIR
    revision = req["revision"]
    path = _stage(staging_dir, f"test-{revision}.json", req)
    try:
        summary, detail = _run("keycloak-broker-test", path, timeout=TEST_TIMEOUT_SECONDS, secret=None)
    finally:
        path.unlink(missing_ok=True)
    if summary is None:
        return {"state": "failed", "ok": False, "revision": revision, "detail": detail}
    ok = summary.get("ok") is True and summary.get("state") == "tested"
    return {
        "state": "tested" if ok else "failed",
        "ok": ok,
        "revision": summary.get("revision", revision),
        "detail": str(summary.get("detail") or "")[:300],
    }


def read_mgmt_egress_state(path: Path | None = None) -> dict[str, Any]:
    """``{ready: True|False|None, state, reason}``; ``None`` when the file is missing or unreadable."""
    p = path or MGMT_EGRESS_STATE
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"ready": None, "state": "unknown", "reason": "the management egress state is not written"}
    except (OSError, ValueError):
        return {"ready": None, "state": "unknown", "reason": "the management egress state cannot be read"}
    state = doc.get("state") if isinstance(doc, dict) else None
    if state in ("ready", "degraded"):
        return {"ready": True, "state": state, "reason": ""}
    if state == "not_ready":
        raw = str(doc.get("reason") or "no reason given")[:200]
        return {"ready": False, "state": state, "reason": _EGRESS_REASONS.get(raw, raw)}
    return {"ready": None, "state": "unknown", "reason": "the management egress state cannot be read"}
