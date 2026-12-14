"""HTTPS inspection decision for CONNECT tunnels (R1).

When ``SWG_TLS_INSPECTION`` is on, the Wasm filter routes a CONNECT tunnel to the TLS
bump service when the CONNECT verdict carries ``"inspect": true``; every request inside
the tunnel is then classified with its full URL (block page, remote-browser redirect,
DLP and file scanning on HTTPS).

Never inspected:
- IP literals and single-label names (no certificate can be minted for them);
- the never-inspect list: built-in services that pin their certificates or must not
  be decrypted (operating-system updates, Apple device services), plus the operator's
  own suffixes in ``SWG_TLS_INSPECT_BYPASS`` (comma-separated: banks, health portals,
  anything that breaks under inspection).
"""

from __future__ import annotations

import ipaddress
import os
import re
from urllib.parse import urlsplit

from . import config

# Certificate-pinned or update channels (one list: sidecar/app/connect_policy.py, F-084).
from .connect_policy import DEFAULT_BYPASS_SUFFIXES  # noqa: E402

_LABEL = re.compile(r"^[a-z0-9-]{1,63}$")


def _host_of(url_or_host: str) -> str:
    raw = (url_or_host or "").strip().lower()
    if "://" in raw:
        raw = urlsplit(raw).hostname or ""
    elif raw.startswith("["):
        return ""
    else:
        raw = raw.rsplit(":", 1)[0] if raw.count(":") == 1 else raw
    return raw.strip(".")


def bypass_suffixes() -> tuple[str, ...]:
    extra = [s.strip().lower().lstrip(".") for s in (os.getenv("SWG_TLS_INSPECT_BYPASS") or "").split(",")]
    return DEFAULT_BYPASS_SUFFIXES + tuple(s for s in extra if s)


def should_inspect(url_or_host: str) -> bool:
    """True when this CONNECT target is decrypted by the TLS bump."""
    if not config.TLS_INSPECTION_ENABLED:
        return False
    host = _host_of(url_or_host)
    if not host or "." not in host:
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    if not all(_LABEL.match(label) for label in host.split(".")):
        return False
    for suffix in bypass_suffixes():
        if host == suffix or host.endswith("." + suffix):
            return False
    return True
