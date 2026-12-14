"""Validate the agent control-plane URL. Never derive it from request headers."""

from __future__ import annotations

from urllib.parse import urlparse

from . import config


def forbidden_control_plane_hosts() -> set[str]:
    raw = getattr(config, "PILOT_FORBIDDEN_CONTROL_PLANE_HOSTS", "") or ""
    hosts = {part.strip().lower() for part in str(raw).split(",") if part.strip()}
    mgmt = (getattr(config, "SWG_MGMT_IP", "") or "").strip().lower()
    if mgmt:
        hosts.add(mgmt)
    return hosts


def forbidden_control_plane_ports() -> set[int]:
    raw = getattr(config, "PILOT_FORBIDDEN_CONTROL_PLANE_PORTS", "") or "8080"
    out: set[int] = set()
    for part in str(raw).split(","):
        part = part.strip()
        if not part:
            continue
        try:
            out.add(int(part))
        except ValueError:
            continue
    if not out:
        out.add(8080)
    return out


def validate_control_plane_url(raw: str) -> tuple[str, str]:
    """Return (normalized_url, "") or ("", reason). Never raises."""
    text = (raw or "").strip()
    if not text:
        return "", "empty"
    parsed = urlparse(text)
    if parsed.scheme not in ("http", "https"):
        return "", "scheme"
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        return "", "userinfo"
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return "", "host"
    if host in forbidden_control_plane_hosts():
        return "", "forbidden_host"
    try:
        port = parsed.port
    except ValueError:
        return "", "port"
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    if port in forbidden_control_plane_ports():
        return "", "forbidden_port"
    if parsed.path not in ("", "/"):
        return "", "path"
    if parsed.query or parsed.fragment:
        return "", "extra"
    return f"{parsed.scheme}://{host}:{port}", ""
