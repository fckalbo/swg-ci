"""Leaf certificate issue / promote (PKI worker half). Envoy reloads via SDS; Admin UI via entrypoint."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Callable

from cryptography import x509

from . import crypto as cert_crypto
from .admin_ui_tls_probe import admin_ui_probe_target, poll_served_fingerprint
from .ca_lifecycle import sync_envoy_certs_copy
from .ca_store import fingerprint_sha256, leaf_valid_days, load_pem_cert

LOG = logging.getLogger("certmgmt.leaf_rotator")

try:
    import cert_rotation_lib as crl  # type: ignore
except ImportError:
    from scripts.runtime import cert_rotation_lib as crl  # type: ignore

_ADMIN_UI_TLS_POLL_TIMEOUT = 10.0
# Envoy (root in the derived image after nft) and the rotator (uid 10004) share this leaf.
# Mode 0640: owner+group read, never world-readable (compose mounts: certs/envoy → Envoy,
# certs/ → cert-rotator).
_SERVER_KEY_MODE = 0o640


def _normalize_fp(value: str) -> str:
    return value.upper().replace("SHA256", "").replace("FINGERPRINT=", "").replace(":", "").strip()


def _expected_admin_ui_fingerprint(cfg: dict[str, Any]) -> str:
    cert_path = cfg.get("admin_ui_cert")
    if cert_path is None or not Path(cert_path).is_file():
        raise FileNotFoundError(f"Admin UI certificate missing: {cert_path}")
    cert = load_pem_cert(Path(cert_path))
    return _normalize_fp(fingerprint_sha256(cert))


def _leaf_sans(cert: x509.Certificate) -> tuple[list[str], list[str]]:
    """DNS and IP names the leaf carries (empty lists when it has no SAN extension)."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return [], []
    return (
        [str(name) for name in san.get_values_for_type(x509.DNSName)],
        [str(ip) for ip in san.get_values_for_type(x509.IPAddress)],
    )


def wait_admin_ui_serves_fingerprint(cfg: dict[str, Any], expected: str, timeout: float = _ADMIN_UI_TLS_POLL_TIMEOUT) -> bool:
    """Wait until the Admin UI entrypoint has reloaded nginx onto the new leaf (no Docker socket)."""
    host, port = admin_ui_probe_target(cfg)
    outcome, served, detail = poll_served_fingerprint(host, port, expected, timeout=timeout)
    if outcome == "match":
        return True
    LOG.warning(
        "Admin UI TLS fingerprint not matched after promote (outcome=%s served=%s expected=%s detail=%s)",
        outcome,
        served,
        expected,
        detail,
    )
    return False


def run_leaf_rotation(
    cfg: dict[str, Any],
    client: Any = None,  # retained for call-site compatibility; unused (no Docker socket)
    leaf_opts: dict[str, Any] | None = None,
    *,
    on_success: Callable[[], None] | None = None,
    on_failure: Callable[[], None] | None = None,
) -> bool:
    """Issue and promote the inspection leaf. Envoy picks it up via SDS (no restart)."""
    del client  # no Docker socket on the rotator
    target_cert: Path = cfg["target_cert"]
    target_key: Path = cfg["target_key"]
    ca_cert: Path = cfg["ca_cert"]
    ca_key: Path = cfg["ca_key"]
    opts = leaf_opts or {}

    rotate_root, backup_dir = crl.ensure_rotate_dirs(target_cert)
    stage_crt = rotate_root / "server.crt.new"
    stage_key = rotate_root / "server.key.new"

    old_leaf = crl.load_first_leaf_cert(target_cert)
    domain = (opts.get("common_name") or "").strip() or crl.primary_identity_dns(old_leaf)
    dns_sans = list(opts.get("dns_sans") or [])
    ip_sans = list(opts.get("ip_sans") or [])
    validity_days = int(opts.get("validity_days") or leaf_valid_days())
    identity_override = bool(
        opts.get("common_name") or opts.get("dns_sans") or opts.get("ip_sans")
    )
    if not identity_override:
        # W10 A33 (B-123): a renewal (30-minute check, CA switch, renew without names) reissues
        # every name the current leaf carries: none added, none dropped.
        dns_sans, ip_sans = _leaf_sans(old_leaf)

    chain_pem, key_pem = cert_crypto.issue_leaf_pem(
        domain,
        ca_cert,
        ca_key,
        dns_sans=dns_sans,
        ip_sans=ip_sans,
        validity_days=validity_days,
    )
    stage_crt.write_text(chain_pem, encoding="utf-8")
    stage_key.write_text(key_pem, encoding="utf-8")
    os.chmod(stage_key, _SERVER_KEY_MODE)

    new_leaf = crl.load_first_leaf_cert(stage_crt)
    crl.validate_new_leaf(
        old_leaf,
        new_leaf,
        stage_key,
        ca_cert,
        require_same_identity=not identity_override,
    )

    tag = crl.utc_now().strftime("%Y%m%dT%H%M%SZ")
    backup_crt, backup_key = crl.backup_pair(target_cert, target_key, backup_dir, tag)

    try:
        # Leaf hand-over order into the live paths (then sync_envoy_certs_copy mirrors into
        # certs/envoy which Envoy watches):
        #   1) rename server.crt into place
        #   2) rename server.key into place
        # SDS (static /etc/envoy/sds/leaf.yaml) points at those filenames; watched_directory
        # is /etc/envoy/certs. On the first directory event the pair is mismatched, so Envoy
        # keeps the previous secret; on the second event both files match and the new leaf
        # is served. A CA-activation sync that only refreshes ca.crt (or re-copies the same
        # leaf) must leave the next leaf reload working — SDS config is not rewritten.
        crl.atomic_replace(stage_crt, target_cert)
        crl.atomic_replace(stage_key, target_key)
        os.chmod(target_key, _SERVER_KEY_MODE)
        sync_envoy_certs_copy(certs_dir=ca_cert.parent, strict=True)
    except OSError:
        LOG.exception("Atomic promote failed; restoring active files from backup if needed")
        try:
            crl.restore_pair(backup_crt, backup_key, target_cert, target_key)
            os.chmod(target_key, _SERVER_KEY_MODE)
            sync_envoy_certs_copy(certs_dir=ca_cert.parent, strict=True)
        except OSError:
            LOG.exception("Restore from backup failed")
        if on_failure:
            on_failure()
        raise

    if on_success:
        on_success()
    LOG.info(
        "Certificate rotation completed for domain %s (dns_sans=%s ip_sans=%s days=%s; Envoy SDS reload, no restart)",
        domain,
        dns_sans,
        ip_sans,
        validity_days,
    )
    return True


# --- Compatibility stubs (tests / older call sites). Docker socket is gone. -----------------

def wait_container_healthy(client: Any, name: str, timeout: int, poll: float) -> bool:
    del client, name, timeout, poll
    LOG.warning("wait_container_healthy: Docker socket removed; health is file/TLS probe based")
    return False


def resolve_container(client: Any, name: str):
    del client
    raise RuntimeError(f"Docker socket removed; cannot resolve container {name!r}")


def restart_and_wait(client: Any, name: str, cfg: dict[str, Any]) -> bool:
    del client, name, cfg
    LOG.warning("restart_and_wait: Docker socket removed; callers must use SDS / entrypoint reload")
    return False


def reload_or_restart_admin_ui(client: Any, name: str, cfg: dict[str, Any]) -> tuple[bool, str]:
    """Wait for the Admin UI entrypoint mtime loop to serve the new leaf (no Docker).

    If Admin UI is not reachable (compose service down / unit test), the promoted
    files stay on disk for the entrypoint watcher — that is success, not a rollback.
    Rollback only when a live listener serves a mismatched certificate.
    """
    del client, name
    try:
        expected = _expected_admin_ui_fingerprint(cfg)
    except Exception as exc:
        LOG.warning("Cannot read Admin UI leaf for fingerprint check: %s", exc)
        return True, "no_fingerprint"
    host, port = admin_ui_probe_target(cfg)
    timeout = float(cfg.get("health_timeout") or _ADMIN_UI_TLS_POLL_TIMEOUT)
    poll = float(cfg.get("health_poll") or 0.25)
    outcome, served, detail = poll_served_fingerprint(
        host, port, expected, timeout=timeout, poll=poll
    )
    if outcome == "match":
        return True, "entrypoint_reload"
    if outcome == "error":
        # Not listening / DNS failure: entrypoint will pick up the files when the UI runs.
        LOG.info(
            "Admin UI TLS probe unreachable after promote (detail=%s); leaving files for entrypoint",
            detail,
        )
        return True, "not_running"
    LOG.warning(
        "Admin UI TLS fingerprint mismatch after promote (served=%s expected=%s detail=%s)",
        served,
        expected,
        detail,
    )
    return False, "fingerprint_timeout"
