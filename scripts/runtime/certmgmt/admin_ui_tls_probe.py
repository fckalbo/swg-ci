"""Probe TLS certificate served by the optional Admin UI HTTPS listener (from cert-rotator)."""

from __future__ import annotations

import hashlib
import logging
import os
import socket
import ssl
import time

LOG = logging.getLogger("certmgmt.admin_ui_tls_probe")


def normalize_fingerprint_hex(value: str) -> str:
    return value.upper().replace("SHA256", "").replace("FINGERPRINT=", "").replace(":", "").strip()


def probe_tls_cert_sha256(
    host: str,
    port: int = 8443,
    *,
    timeout: float = 5.0,
) -> tuple[str | None, str | None]:
    """Return (uppercase sha256 hex of peer DER cert, None) or (None, error text)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
                if not der:
                    return None, "no peer certificate"
                return hashlib.sha256(der).hexdigest().upper(), None
    except OSError as exc:
        return None, str(exc)


def admin_ui_probe_target(cfg: dict | None = None) -> tuple[str, int]:
    cfg = cfg or {}
    host = (
        os.environ.get("ADMIN_UI_TLS_PROBE_HOST")
        or cfg.get("admin_ui_tls_probe_host")
        or "admin-ui"
    ).strip()
    port = int(os.environ.get("ADMIN_UI_TLS_PROBE_PORT") or cfg.get("admin_ui_tls_probe_port") or 8443)
    return host, port


def poll_served_fingerprint(
    host: str,
    port: int,
    expected_hex: str,
    *,
    timeout: float = 10.0,
    poll: float = 0.25,
) -> tuple[str, str | None, str | None]:
    """
    Poll until served fingerprint matches expected, timeout, or persistent errors.

    Returns (outcome, served_hex_or_none, detail):
      outcome in {match, mismatch, error}
    """
    expected = normalize_fingerprint_hex(expected_hex)
    deadline = time.monotonic() + timeout
    last_served: str | None = None
    last_err: str | None = None
    saw_cert = False
    while time.monotonic() < deadline:
        served, err = probe_tls_cert_sha256(host, port)
        if served:
            saw_cert = True
            last_served = served
            if normalize_fingerprint_hex(served) == expected:
                return "match", served, None
            last_err = f"served {served} != expected {expected}"
        else:
            last_err = err
        time.sleep(poll)
    if saw_cert and last_served:
        return "mismatch", last_served, last_err
    return "error", last_served, last_err
