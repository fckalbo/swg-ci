"""W9-2: metrics push on the HA lab host (design §4.6). The Go ``amastan-agent`` does the same on built images.

``apply(body)`` takes the sidecar's full desired state ``{enabled, destinations}``: it checks every
destination first (name rule, URL custody, a CA that parses, secrets or files present), then creates
the folder tree (0700, owned by the image's ``nobody``; a symlinked folder is refused), writes the
secret files (0600, owned by ``nobody``), writes ``agent.yml``, removes the files of destinations no
longer listed, and starts, reloads (SIGHUP) or stops the ``metrics-push`` service by the stop rule.
Nothing here logs the body, a token or a PEM; a ``ValueError`` names the field, never the value.

The data subnet is the interface prefix holding ``SWG_DATA_IP`` plus its /32 (``ip -j addr``); the
reply reports it (``data_cidrs``) so the sidecar refuses it next time before calling an agent.

The URL rule is a copy of ``sidecar/app/metrics_custody.py`` (this agent is installed on its own and
cannot import the sidecar); both are held to ``sidecar/tests/fixtures/w9_2_url_custody_cases.json``.
TODO(W9-2 follow-up, after feat/w9-4-idp-broker merges): the embedded-IPv4 set of
``sidecar/app/identity/broker_host.py`` here and in the sidecar.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import json
import re
import ssl
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import metrics_render

logger = logging.getLogger(__name__)

BASE_DIR = "/var/lib/amastan/metrics-push"
SECRETS_DIR = Path(BASE_DIR) / "secrets" / "remote_write"
AGENT_CONFIG = Path(BASE_DIR) / "agent.yml"
NAME_RULE = "^[a-z0-9][a-z0-9-]{0,62}$"
# uid/gid of `nobody` in the pinned prom/prometheus image (read offline with `id`, design fact 5).
NOBODY_UID = 65534
NOBODY_GID = 65534
SERVICE = "metrics-push"
BODY_KEYS = frozenset({"enabled", "destinations"})
DEST_KEYS = frozenset({"name", "url", "profile", "ca_pem", "token"})
MAX_DESTINATIONS = 16
# W9-SEC1 R2: the program this root agent runs is fixed (no AMASTAN_* value from the environment).
APPLY_CMD = "/home/swg/swg-project/scripts/appliance/apply-metrics-push.sh"
APPLY_TIMEOUT_S = 120.0

_NAME = re.compile(NAME_RULE)
# The same patterns as sidecar/app/proxy_dest_guard.py (NUMERIC_HOST / CANONICAL_IPV4).
_NUMERIC = re.compile(r"^(?:0[xX][0-9a-fA-F]+|\d+)(?:\.(?:0[xX][0-9a-fA-F]+|\d+)){0,3}$")
_CANONICAL = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$")
_FIXED = ("127.0.0.0/8", "0.0.0.0/8", "169.254.0.0/16", "::1/128", "::/128", "fe80::/10")
DOCKER_CIDRS = (
    "172.17.0.0/16", "172.18.0.0/15", "172.20.0.0/14", "172.24.0.0/14", "172.28.0.0/15",
    "172.30.128.0/17", "172.31.128.0/17", "10.213.80.0/24", "172.30.0.0/24", "172.31.1.0/28",
    "172.31.2.0/29", "172.31.3.0/29", "172.31.4.0/28",
)  # fmt: skip


def push_action(*, enabled: bool, n_destinations: int, running: bool) -> str:
    """The stop rule (§4.6): start, reload, stop or none."""
    want = enabled and n_destinations > 0
    if want:
        return "reload" if running else "start"
    return "stop" if running else "none"


def _ip_addr_json() -> list[dict[str, Any]]:
    try:
        proc = subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True, check=False, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("cannot read the data interface") from exc
    if proc.returncode != 0:
        raise RuntimeError("cannot read the data interface")
    try:
        out = json.loads(proc.stdout or "[]")
    except ValueError as exc:
        raise RuntimeError("cannot read the data interface") from exc
    return out if isinstance(out, list) else []


def data_cidrs() -> list[str]:
    """The data plane a destination may not be in: ``SWG_DATA_IP``/32 and the prefix of its interface.

    Fails closed: when ``SWG_DATA_IP`` is set and the interfaces cannot be read, nothing is applied.
    """
    raw = (os.getenv("SWG_DATA_IP") or "").strip()
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return []
    out = [str(ipaddress.ip_network(ip))]
    for link in _ip_addr_json():
        for a in link.get("addr_info") or [] if isinstance(link, dict) else []:
            try:
                iface = ipaddress.ip_interface(f"{a.get('local')}/{int(a.get('prefixlen'))}")
            except (TypeError, ValueError):
                continue
            if iface.ip == ip and str(iface.network) not in out:
                out.append(str(iface.network))
    return out


def _canonical_ip(host: str) -> str | None:
    if ":" in host:
        # A zone (``fe80::1%25eth0``) names an interface, never another address: dropped before the
        # range checks, as the Go agent's WithZone("") and sidecar/app/metrics_custody.py (R5 item 1).
        host = host.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(ip)


def _in(canon: str, cidrs) -> bool:
    net = ipaddress.ip_network(canon)
    for cidr in cidrs:
        ref = ipaddress.ip_network(cidr, strict=False)
        if ref.version == net.version and net.subnet_of(ref):
            return True
    return False


def refused_url_reason(url: str, cidrs=()) -> str | None:
    try:
        parts = urlsplit((url or "").strip())
        host = (parts.hostname or "").strip().rstrip(".").lower()
        _ = parts.port
    except ValueError:
        return "not a valid URL"
    if parts.scheme != "https":
        return "only https:// destinations"
    if not host:
        return "no host"
    if parts.username or parts.password:
        return "credentials in the URL"
    if host == "localhost" or host.endswith(".localhost"):
        return "loopback name"
    canon = _canonical_ip(host)
    if not canon:
        return "non-canonical numeric address" if _NUMERIC.fullmatch(host) and not _CANONICAL.fullmatch(host) else None
    if _in(canon, _FIXED):
        return "loopback, unspecified or link-local address"
    if _in(canon, cidrs):
        return "data-plane address"
    if _in(canon, DOCKER_CIDRS):
        return "appliance container address"
    return None


def _target(name: str, suffix: str) -> Path:
    """A file in the secrets folder, never outside it, never through a symlink."""
    if not _NAME.fullmatch(name or ""):
        raise ValueError("name: lower-case letters, digits and '-' only (max 63)")
    path = SECRETS_DIR / f"{name}{suffix}"
    if os.path.realpath(path.parent) != os.path.realpath(SECRETS_DIR):
        raise ValueError("name: outside the secrets folder")
    if path.is_symlink():
        raise ValueError("name: the secret file is a link")
    return path


def _ensure_tree() -> None:
    """base/secrets/remote_write: created 0700, owned by nobody; a folder that is a link is refused."""
    base = SECRETS_DIR.parent.parent
    base.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    for d in (base, SECRETS_DIR.parent, SECRETS_DIR):
        if d.is_symlink():
            raise ValueError("secrets: the folder is a link")
        if not d.exists():
            d.mkdir(mode=0o700)
        elif not d.is_dir():
            raise ValueError("secrets: the folder is not a directory")
        os.chmod(d, 0o700)
        os.chown(d, NOBODY_UID, NOBODY_GID)


def _valid_ca_pem(pem: str) -> bool:
    """A real parse (stdlib ssl), not markers: every block must be a certificate OpenSSL loads."""
    if "-----BEGIN CERTIFICATE-----" not in pem or "PRIVATE KEY" in pem:
        return False
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=pem)
    except (ssl.SSLError, ValueError):
        return False
    return True


def _write_file(path: Path, text: str) -> None:
    """Temp file with O_NOFOLLOW|O_CREAT|O_EXCL in the same folder, 0600, owner nobody, fsync, rename."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fchmod(fh.fileno(), 0o600)
            os.fsync(fh.fileno())
        os.chown(tmp, NOBODY_UID, NOBODY_GID)
        os.replace(tmp, path)
        os.chown(path, NOBODY_UID, NOBODY_GID)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def _check(body: Any, cidrs: list[str]) -> tuple[bool, list[dict[str, Any]]]:
    if not isinstance(body, dict) or set(body) - BODY_KEYS or not isinstance(body.get("enabled"), bool):
        raise ValueError("body: {enabled, destinations}")
    dests = body.get("destinations")
    if not isinstance(dests, list) or len(dests) > MAX_DESTINATIONS:
        raise ValueError(f"destinations: a list of at most {MAX_DESTINATIONS}")
    profiles = metrics_render.load_profiles()
    seen: set[str] = set()
    out = []
    for d in dests:
        if not isinstance(d, dict) or set(d) - DEST_KEYS:
            raise ValueError("destination: unknown keys")
        name = d.get("name")
        if not isinstance(name, str):
            raise ValueError("name: required")
        tok, ca = _target(name, ".token"), _target(name, ".ca.pem")
        if name in seen:
            raise ValueError("name: listed twice")
        seen.add(name)
        reason = refused_url_reason(str(d.get("url") or ""), cidrs)
        if reason:
            raise ValueError(f"url refused: {reason}")
        profile = d.get("profile") or "operations"
        if profile not in profiles["push"]:
            raise ValueError("profile: operations or blocks_incidents")
        has_secrets = "token" in d or "ca_pem" in d
        if has_secrets:
            if not str(d.get("token") or "").strip():
                raise ValueError("token: required with ca_pem")
            if not _valid_ca_pem(str(d.get("ca_pem") or "")):
                raise ValueError("ca_pem: not a PEM certificate")
        elif not (tok.is_file() and ca.is_file()):
            raise ValueError("destination: no secret files on this host; add it again")
        out.append({**d, "profile": profile})
    return body["enabled"], out


def _run(cmd: list[str]) -> None:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=APPLY_TIMEOUT_S)
    if proc.returncode != 0:
        logger.warning("metrics push: %s %s exited %s", Path(cmd[0]).name, cmd[1] if len(cmd) > 1 else "", proc.returncode)
        raise RuntimeError("metrics-push service change failed")


def _running() -> bool:
    try:
        proc = subprocess.run(
            ["docker", "ps", "-q", "--filter", f"label=com.docker.compose.service={SERVICE}"],
            capture_output=True, text=True, check=False, timeout=15,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("cannot read the metrics-push service state") from exc
    if proc.returncode != 0:
        raise RuntimeError("cannot read the metrics-push service state")
    return bool(proc.stdout.strip())


def _command(action: str) -> list[str]:
    # apply-metrics-push.sh takes exactly: up | HUP | stop, then the service name.
    verb = {"start": "up", "reload": "HUP", "stop": "stop"}[action]
    return [APPLY_CMD, verb, SERVICE]


def apply(body: Any) -> dict[str, Any]:
    """Apply the desired state. Raises ValueError (refused, nothing changed) or RuntimeError."""
    cidrs = data_cidrs()
    enabled, dests = _check(body, cidrs)
    running = _running()
    _ensure_tree()
    for d in dests:
        if "token" in d:
            _write_file(_target(d["name"], ".ca.pem"), d["ca_pem"])
            _write_file(_target(d["name"], ".token"), d["token"])
    keep = {f"{d['name']}{s}" for d in dests for s in (".token", ".ca.pem")}
    for f in SECRETS_DIR.iterdir() if SECRETS_DIR.is_dir() else ():
        if f.name not in keep and not f.name.startswith("."):
            f.unlink()
    action = push_action(enabled=enabled, n_destinations=len(dests), running=running)
    if dests:
        _write_file(AGENT_CONFIG, metrics_render.dumps(metrics_render.agent_config(dests, metrics_render.load_profiles())))
    elif AGENT_CONFIG.is_file() and not AGENT_CONFIG.is_symlink():
        AGENT_CONFIG.unlink()
    if action != "none":
        _run(_command(action))
    logger.info("metrics push: %s (%d destination(s))", action, len(dests))
    state = "running" if action in ("start", "reload") or (action == "none" and running) else "stopped"
    return {"state": state, "destinations": [d["name"] for d in dests], "data_cidrs": cidrs}
