"""Pilot-CA leaf lifecycle for the optional management-plane Admin UI listener."""

from __future__ import annotations

import ipaddress
import logging
import os
import shutil
import signal
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from . import crypto as cert_crypto
from .ca_store import admin_ui_valid_days, cert_meta, leaf_valid_days, leaf_warn_days

try:
    import cert_rotation_lib as crl  # type: ignore
except ImportError:
    from scripts.runtime import cert_rotation_lib as crl  # type: ignore

from .leaf_rotator import reload_or_restart_admin_ui

LOG = logging.getLogger("certmgmt.admin_ui")

CERT_SOURCE_MARKER = ".admin-ui-cert-source"
CERT_SOURCE_CA = "ca-issued"
CERT_SOURCE_IMPORTED = "imported"


def _cert_source_path(cert_path: Path) -> Path:
    return cert_path.parent / CERT_SOURCE_MARKER


def _read_cert_source(cert_path: Path) -> str:
    marker = _cert_source_path(cert_path)
    if marker.is_file():
        value = marker.read_text(encoding="utf-8").strip().lower()
        if value in {CERT_SOURCE_CA, CERT_SOURCE_IMPORTED}:
            return value
    return CERT_SOURCE_CA


def _write_cert_source(cert_path: Path, source: str) -> None:
    if source not in {CERT_SOURCE_CA, CERT_SOURCE_IMPORTED}:
        raise ValueError("invalid admin UI certificate source")
    _cert_source_path(cert_path).write_text(source + "\n", encoding="utf-8")


def _normalize_fqdn(value: str | None) -> str:
    fqdn = (value or "").strip().lower().rstrip(".")
    if not fqdn:
        return ""
    if len(fqdn) > 253 or ".." in fqdn:
        raise ValueError("SWG_ADMIN_FQDN is not a valid hostname")
    labels = fqdn.split(".")
    for label in labels:
        if not label or len(label) > 63:
            raise ValueError("SWG_ADMIN_FQDN is not a valid hostname")
        if not all(ch.isalnum() or ch == "-" for ch in label):
            raise ValueError("SWG_ADMIN_FQDN is not a valid hostname")
        if label.startswith("-") or label.endswith("-"):
            raise ValueError("SWG_ADMIN_FQDN is not a valid hostname")
    return fqdn


def certificate_config(
    scheme: str,
    management_ip: str,
    cert_path: str,
    key_path: str,
    admin_fqdn: str | None = None,
) -> dict[str, Any]:
    scheme = (scheme or "http").strip().lower()
    if scheme not in {"http", "https"}:
        raise ValueError("ADMIN_UI_SCHEME must be http or https")
    management_ip = (management_ip or "").strip()
    fqdn = ""
    if scheme == "https":
        if not management_ip:
            raise ValueError("SWG_MGMT_IP is required when ADMIN_UI_SCHEME=https")
        try:
            address = ipaddress.ip_address(management_ip)
        except ValueError as exc:
            raise ValueError(
                "SWG_MGMT_IP must be a valid IPv4 address when ADMIN_UI_SCHEME=https"
            ) from exc
        if not isinstance(address, ipaddress.IPv4Address):
            raise ValueError("SWG_MGMT_IP must be a valid IPv4 address when ADMIN_UI_SCHEME=https")
        management_ip = str(address)
        fqdn = _normalize_fqdn(admin_fqdn or os.environ.get("SWG_ADMIN_FQDN"))
    return {
        "admin_ui_scheme": scheme,
        "admin_ui_mgmt_ip": management_ip,
        "admin_ui_fqdn": fqdn,
        "admin_ui_cert": Path(cert_path),
        "admin_ui_key": Path(key_path),
        "admin_ui_container": "admin-ui",
    }


def _leaf_sans(leaf: x509.Certificate) -> tuple[set[str], set[str]]:
    dns: set[str] = set()
    ips: set[str] = set()
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    for name in san:
        if isinstance(name, x509.DNSName):
            dns.add(str(name.value).lower().rstrip("."))
        elif isinstance(name, x509.IPAddress):
            ips.add(str(name.value))
    return dns, ips


def _identity_matches_leaf(cfg: dict[str, Any], leaf: x509.Certificate) -> bool:
    dns, ips = _leaf_sans(leaf)
    mgmt = cfg["admin_ui_mgmt_ip"]
    fqdn = (cfg.get("admin_ui_fqdn") or "").strip().lower()
    if mgmt not in ips:
        return False
    if fqdn and fqdn not in dns:
        return False
    return True


def _leaf_is_signed_by_current_ca(leaf: x509.Certificate, ca_path: Path) -> bool:
    ca = crl.load_first_leaf_cert(ca_path)
    if leaf.issuer != ca.subject:
        return False
    ca_key = ca.public_key()
    if not isinstance(ca_key, rsa.RSAPublicKey):
        return False
    try:
        ca_key.verify(
            leaf.signature,
            leaf.tbs_certificate_bytes,
            padding.PKCS1v15(),
            leaf.signature_hash_algorithm,
        )
    except (InvalidSignature, ValueError):
        return False
    return True


def _certificate_needs_rotation(cfg: dict[str, Any]) -> bool:
    cert_path: Path = cfg["admin_ui_cert"]
    key_path: Path = cfg["admin_ui_key"]
    if not cert_path.is_file() or not key_path.is_file():
        return True
    if _read_cert_source(cert_path) == CERT_SOURCE_IMPORTED:
        return False
    try:
        leaf = crl.load_first_leaf_cert(cert_path)
        crl.assert_public_key_matches_cert(key_path, leaf)
        if not _leaf_is_signed_by_current_ca(leaf, cfg["ca_cert"]):
            return True
        if not _identity_matches_leaf(cfg, leaf):
            return True
        now = datetime.now(timezone.utc)
        if leaf.not_valid_before_utc > now or leaf.not_valid_after_utc <= now:
            return True
        days_left = crl.days_to_expiry(crl.certificate_not_after_utc(leaf))
        return days_left <= cfg["rotate_before_days"]
    except Exception as exc:
        LOG.warning("Existing Admin UI certificate is invalid and will be reissued: %s", exc)
        return True


def _reload_admin_ui_if_present(client: Any, cfg: dict[str, Any]) -> tuple[bool, str]:
    """Wait for the Admin UI entrypoint mtime loop (no Docker socket)."""
    del client
    name = cfg.get("admin_ui_container") or "admin-ui"
    return reload_or_restart_admin_ui(None, name, cfg)


def run_admin_ui_leaf_rotation(cfg: dict[str, Any], client: Any) -> bool:
    """Issue a management-IP leaf, promote it atomically, and reload Admin UI if running."""
    if not _certificate_needs_rotation(cfg):
        return True

    cert_path: Path = cfg["admin_ui_cert"]
    key_path: Path = cfg["admin_ui_key"]
    ca_cert: Path = cfg["ca_cert"]
    ca_key: Path = cfg["ca_key"]
    rotate_root = cert_path.parent / ".rotate" / "admin-ui"
    backup_dir = rotate_root / "backup"
    rotate_root.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)

    stage_cert = rotate_root / "admin-ui.crt.new"
    stage_key = rotate_root / "admin-ui.key.new"
    fqdn = (cfg.get("admin_ui_fqdn") or "").strip()
    dns_sans = [fqdn] if fqdn else []
    chain_pem, key_pem = cert_crypto.issue_leaf_pem(
        fqdn or cfg["admin_ui_mgmt_ip"],
        ca_cert,
        ca_key,
        dns_sans=dns_sans,
        ip_sans=[cfg["admin_ui_mgmt_ip"]],
        validity_days=admin_ui_valid_days(),
    )
    stage_cert.write_text(chain_pem, encoding="utf-8")
    stage_key.write_text(key_pem, encoding="utf-8")
    os.chmod(stage_key, 0o600)

    new_leaf = crl.load_first_leaf_cert(stage_cert)
    crl.validate_new_leaf(new_leaf, new_leaf, stage_key, ca_cert, require_same_identity=False)
    if not _identity_matches_leaf(cfg, new_leaf):
        raise ValueError("Issued Admin UI certificate does not contain required SAN entries")

    tag = crl.utc_now().strftime("%Y%m%dT%H%M%SZ")
    backup_cert = backup_dir / tag / "admin-ui.crt"
    backup_key = backup_dir / tag / "admin-ui.key"
    if cert_path.is_file() or key_path.is_file():
        backup_cert.parent.mkdir(parents=True, exist_ok=True)
        if cert_path.is_file():
            shutil.copy2(cert_path, backup_cert)
        if key_path.is_file():
            shutil.copy2(key_path, backup_key)

    cert_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        crl.atomic_replace(stage_cert, cert_path)
        crl.atomic_replace(stage_key, key_path)
        os.chmod(key_path, 0o600)
        _write_cert_source(cert_path, CERT_SOURCE_CA)
    except OSError:
        LOG.exception("Admin UI certificate promotion failed; restoring previous files")
        if backup_cert.is_file():
            shutil.copy2(backup_cert, cert_path)
        else:
            cert_path.unlink(missing_ok=True)
        if backup_key.is_file():
            shutil.copy2(backup_key, key_path)
            os.chmod(key_path, 0o600)
        else:
            key_path.unlink(missing_ok=True)
        raise

    try:
        reloaded, method = _reload_admin_ui_if_present(client, cfg)
    except Exception:
        LOG.exception("Could not reload Admin UI after certificate renewal")
        reloaded, method = False, "error"
    if not reloaded:
        LOG.error(
            "Admin UI did not become healthy after certificate renewal (%s); restoring previous files",
            method,
        )
        if backup_cert.is_file():
            shutil.copy2(backup_cert, cert_path)
        else:
            cert_path.unlink(missing_ok=True)
        if backup_key.is_file():
            shutil.copy2(backup_key, key_path)
            os.chmod(key_path, 0o600)
        else:
            key_path.unlink(missing_ok=True)
        try:
            _reload_admin_ui_if_present(client, cfg)
        except Exception:
            LOG.exception("Admin UI rollback reload failed")
        return False

    id_label = cfg["admin_ui_fqdn"] or cfg["admin_ui_mgmt_ip"]
    LOG.info("Admin UI certificate issued for %s (reload=%s)", id_label, method)
    return True


def validate_imported_admin_ui_leaf(cfg: dict[str, Any], leaf: x509.Certificate, key_path: Path) -> None:
    crl.assert_public_key_matches_cert(key_path, leaf)
    if not _identity_matches_leaf(cfg, leaf):
        raise ValueError("imported certificate SANs do not include management IP and optional FQDN")
    now = datetime.now(timezone.utc)
    if leaf.not_valid_before_utc > now or leaf.not_valid_after_utc <= now:
        raise ValueError("imported certificate is expired or not yet valid")
    days_left = crl.days_to_expiry(crl.certificate_not_after_utc(leaf))
    if days_left <= 0:
        raise ValueError("imported certificate is expired")


def import_admin_ui_certificate(
    cfg: dict[str, Any],
    client: Any,
    *,
    cert_pem: str,
    key_pem: str,
) -> dict[str, Any]:
    if cfg.get("admin_ui_scheme") != "https":
        raise ValueError("Admin UI certificate import requires ADMIN_UI_SCHEME=https")
    cert_path: Path = cfg["admin_ui_cert"]
    key_path: Path = cfg["admin_ui_key"]
    if not cert_pem.strip() or "BEGIN CERTIFICATE" not in cert_pem:
        raise ValueError("cert_pem must contain a PEM certificate")
    if not key_pem.strip() or "BEGIN" not in key_pem:
        raise ValueError("key_pem must contain a PEM private key")

    leaf = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
    rotate_root = cert_path.parent / ".rotate" / "admin-ui"
    backup_dir = rotate_root / "backup"
    rotate_root.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)
    stage_cert = rotate_root / "admin-ui.crt.import"
    stage_key = rotate_root / "admin-ui.key.import"
    stage_cert.write_text(cert_pem.strip() + "\n", encoding="utf-8")
    stage_key.write_text(key_pem.strip() + "\n", encoding="utf-8")
    os.chmod(stage_key, 0o600)
    validate_imported_admin_ui_leaf(cfg, leaf, stage_key)

    tag = crl.utc_now().strftime("%Y%m%dT%H%M%SZ")
    backup_cert = backup_dir / tag / "admin-ui.crt"
    backup_key = backup_dir / tag / "admin-ui.key"
    prior_source = _read_cert_source(cert_path) if cert_path.is_file() else CERT_SOURCE_CA
    if cert_path.is_file() or key_path.is_file():
        backup_cert.parent.mkdir(parents=True, exist_ok=True)
        if cert_path.is_file():
            shutil.copy2(cert_path, backup_cert)
        if key_path.is_file():
            shutil.copy2(key_path, backup_key)

    try:
        crl.atomic_replace(stage_cert, cert_path)
        crl.atomic_replace(stage_key, key_path)
        os.chmod(key_path, 0o600)
        _write_cert_source(cert_path, CERT_SOURCE_IMPORTED)
        reloaded, method = _reload_admin_ui_if_present(client, cfg)
    except Exception:
        stage_cert.unlink(missing_ok=True)
        stage_key.unlink(missing_ok=True)
        raise
    finally:
        stage_cert.unlink(missing_ok=True)
        stage_key.unlink(missing_ok=True)

    if not reloaded:
        LOG.error("Admin UI did not reload after certificate import (%s); restoring previous files", method)
        if backup_cert.is_file():
            shutil.copy2(backup_cert, cert_path)
        else:
            cert_path.unlink(missing_ok=True)
        if backup_key.is_file():
            shutil.copy2(backup_key, key_path)
            os.chmod(key_path, 0o600)
        else:
            key_path.unlink(missing_ok=True)
        if cert_path.is_file() and prior_source:
            _write_cert_source(cert_path, prior_source)
        try:
            _reload_admin_ui_if_present(client, cfg)
        except Exception:
            LOG.exception("Admin UI rollback reload failed after import")
        raise RuntimeError(f"Admin UI did not reload after certificate import ({method})")
    meta = admin_ui_status_dict(cfg)
    meta["reload_method"] = method
    return meta


def admin_ui_status_dict(cfg: dict[str, Any]) -> dict[str, Any]:
    cert_path: Path = cfg["admin_ui_cert"]
    # F-148: band the console leaf against its own lifetime (397d), not the CA's.
    warn = leaf_warn_days(lifetime_days=float(admin_ui_valid_days()))
    if not cert_path.is_file():
        return {
            "present": False,
            "source": "missing",
            "path": str(cert_path),
            "health": "missing",
        }
    meta = cert_meta(cert_path)
    leaf = crl.load_first_leaf_cert(cert_path)
    dns, ips = _leaf_sans(leaf)
    meta["sans_dns"] = sorted(dns)
    meta["sans_ip"] = sorted(ips)
    source = _read_cert_source(cert_path)
    meta["source"] = source
    # W2-PF16 / proof attempt 5 finding 29: a ca-issued console leaf that does not verify
    # against the live appliance CA is not healthy (imported leaves are the customer's).
    ca_path = cfg.get("ca_cert")
    if (
        source != CERT_SOURCE_IMPORTED
        and ca_path is not None
        and Path(ca_path).is_file()
        and not _leaf_is_signed_by_current_ca(leaf, Path(ca_path))
    ):
        meta["health"] = "unhealthy"
        meta.pop("pem", None)
        return meta
    days_left = float(meta.get("days_left") or 0)
    if days_left > warn:
        meta["health"] = "healthy"
    else:
        meta["health"] = "approaching_expiry"
    meta.pop("pem", None)
    return meta
