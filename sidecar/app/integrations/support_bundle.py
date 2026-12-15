"""W4-H: redacted diagnostics archive for support.

Includes versions, health summary, compose ps (when available), recent service
log tails, and config with secrets removed by the existing redactor. Planted
test secrets must never appear in the archive.

Config is allowlist-only (never a wholesale SWG_* dump). Every allowlisted key
declares a type; values that do not parse as that type are withheld and never
copied. The shared redactor still runs as a second layer on accepted strings.
Free-text values are not allowed on the allowlist.
"""

from __future__ import annotations

import io
import ipaddress
import json
import logging
import os
import re
import subprocess
import tarfile
from datetime import datetime, timezone
from typing import Any, Literal
from urllib.parse import urlparse

from .. import config
from ..redaction import redact_text

logger = logging.getLogger(__name__)

_WITHHELD_UNEXPECTED = "<withheld: unexpected value>"

_BoolLike = Literal["bool"]
_IntLike = Literal["int"]
_EnumLike = Literal["enum"]
_HostLike = Literal["hostname"]
_UrlLike = Literal["url"]
_ValueType = _BoolLike | _IntLike | _EnumLike | _HostLike | _UrlLike

# Explicit non-secret knobs only. Never add password/token/auth/key-bearing names.
# Free-text is forbidden: every key declares bool | int | enum | hostname | url.
_TYPED_ALLOWLIST: tuple[tuple[str, _ValueType, frozenset[str] | None], ...] = (
    ("TRAFFIC_RETENTION_DAYS", "int", None),
    ("ADMIN_AUTH_LOG_RETENTION_DAYS", "int", None),
    ("DLP_EVIDENCE_RETENTION_DAYS", "int", None),
    ("EDGE_POLICY_ENABLED", "bool", None),
    ("DEV_MODE", "bool", None),
    (
        "SWG_SIDECAR_ROLE",
        "enum",
        frozenset({"all", "classify", "control", "jobs"}),
    ),
    ("SWG_APPLIANCE_MODE", "bool", None),
    ("SWG_SSO_ENABLED", "bool", None),
)

_GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.(?!-)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$"
)
_BOOL_TRUE = frozenset({"1", "true", "yes", "on"})
_BOOL_FALSE = frozenset({"0", "false", "no", "off"})


def _parse_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        s = value.strip().lower()
        if s in _BOOL_TRUE:
            return True
        if s in _BOOL_FALSE:
            return False
    return None


def _parse_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip()
        if not s or not re.fullmatch(r"[+-]?\d+", s):
            return None
        try:
            return int(s)
        except ValueError:
            return None
    return None


def _parse_enum(value: Any, allowed: frozenset[str]) -> str | None:
    if not isinstance(value, str):
        return None
    s = value.strip().lower()
    # Unset sidecar role is the legacy monolith ("all").
    if not s and "all" in allowed:
        return "all"
    if s in allowed:
        return s
    return None


def _parse_hostname(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    s = value.strip()
    if not s or "@" in s or "/" in s or "?" in s or "#" in s or "://" in s:
        return None
    # Strip brackets for IPv6 literals.
    candidate = s[1:-1] if s.startswith("[") and s.endswith("]") else s
    try:
        ipaddress.ip_address(candidate)
        return s
    except ValueError:
        pass
    if _HOSTNAME_RE.fullmatch(s):
        return s
    return None


def _parse_url(value: Any) -> str | None:
    """URL with scheme/host/port/path only — no userinfo or query."""
    if not isinstance(value, str):
        return None
    s = value.strip()
    if not s:
        return None
    try:
        parsed = urlparse(s)
    except Exception:
        return None
    if not parsed.scheme or not parsed.hostname:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    # Empty-user forms like redis://:pass@host still set password in some parsers;
    # also reject any '@' in netloc (userinfo).
    if "@" in (parsed.netloc or ""):
        return None
    if parsed.query or parsed.fragment:
        return None
    # Rebuild without userinfo/query/fragment.
    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host if parsed.port is None else f"{host}:{parsed.port}"
    path = parsed.path or ""
    return f"{parsed.scheme}://{netloc}{path}"


def _coerce_typed(value: Any, kind: _ValueType, enum_vals: frozenset[str] | None) -> Any:
    """Return a typed value, or ``_WITHHELD_UNEXPECTED`` when it does not parse."""
    if kind == "bool":
        parsed = _parse_bool(value)
        return parsed if parsed is not None else _WITHHELD_UNEXPECTED
    if kind == "int":
        parsed = _parse_int(value)
        return parsed if parsed is not None else _WITHHELD_UNEXPECTED
    if kind == "enum":
        parsed = _parse_enum(value, enum_vals or frozenset())
        return parsed if parsed is not None else _WITHHELD_UNEXPECTED
    if kind == "hostname":
        parsed = _parse_hostname(value)
        return parsed if parsed is not None else _WITHHELD_UNEXPECTED
    if kind == "url":
        parsed = _parse_url(value)
        return parsed if parsed is not None else _WITHHELD_UNEXPECTED
    return _WITHHELD_UNEXPECTED


def _safe_git_sha(value: Any) -> str:
    if isinstance(value, str) and _GIT_SHA_RE.fullmatch(value.strip()):
        return value.strip()
    return _WITHHELD_UNEXPECTED


def _redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {str(k): _redact(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact(v) for v in obj]
    if isinstance(obj, str):
        if obj == _WITHHELD_UNEXPECTED:
            return obj
        return redact_text(obj)
    if isinstance(obj, (int, float, bool)) or obj is None:
        return obj
    return redact_text(str(obj))


def _add_text(tar: tarfile.TarFile, name: str, text: str) -> None:
    data = text.encode("utf-8")
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))


def _safe_run(argv: list[str], *, timeout: float = 8.0) -> str:
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except Exception as exc:
        return f"not available: {exc}"
    out = (proc.stdout or "") + (("\n" + proc.stderr) if proc.stderr else "")
    return redact_text(out) if out else f"exit {proc.returncode}"


def _config_snapshot() -> dict[str, Any]:
    """Typed allowlist-only config + env; unexpected shapes are withheld, then redacted."""
    raw: dict[str, Any] = {}
    env_safe: dict[str, Any] = {}
    for key, kind, enum_vals in _TYPED_ALLOWLIST:
        if hasattr(config, key):
            raw[key] = _coerce_typed(getattr(config, key, None), kind, enum_vals)
        if key in os.environ:
            env_safe[key] = _coerce_typed(os.environ[key], kind, enum_vals)
    return _redact({"config": raw, "env_safe": env_safe})


def build_support_bundle_bytes() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        meta = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "includes_browsing_history": False,
            "generator": "ai-swg-support-bundle",
            "redacted": True,
        }
        _add_text(tar, "bundle-meta.json", json.dumps(meta, indent=2))
        raw_sha = os.environ.get("GIT_SHA") or os.environ.get("SWG_GIT_SHA")
        version = {
            "sidecar": getattr(config, "VERSION", None) or getattr(config, "APP_VERSION", None),
            "git_sha": _safe_git_sha(raw_sha) if raw_sha else None,
        }
        _add_text(tar, "versions.json", json.dumps(_redact(version), indent=2))
        _add_text(tar, "config-redacted.json", json.dumps(_config_snapshot(), indent=2))
        _add_text(tar, "compose-ps.txt", _safe_run(["docker", "compose", "ps"]))
        # Recent service logs (best-effort; empty when Docker is absent).
        for svc in ("sidecar", "envoy", "redis", "mongo"):
            _add_text(
                tar,
                f"logs/{svc}.tail.txt",
                _safe_run(["docker", "logs", "--tail", "200", svc], timeout=5.0),
            )
        copy_text = (
            "Amastan support summary\n"
            f"generated_at={meta['generated_at']}\n"
            "includes_browsing_history=false\n"
            "Attach swg-support-bundle.tar.gz. Secrets are redacted.\n"
        )
        _add_text(tar, "copy-for-support.txt", redact_text(copy_text))
    buf.seek(0)
    return buf.read()
