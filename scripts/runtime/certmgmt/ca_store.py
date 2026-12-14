"""Read-only CA / leaf certificate metadata (no private key exposure)."""

from __future__ import annotations

import datetime as dt
import os
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

_DEFAULT_LEAF_VALID_DAYS = 30
_DEFAULT_ADMIN_UI_VALID_DAYS = 397
# CA / non-auto default lifetime used when the caller does not pass lifetime_days (F-148).
_DEFAULT_CA_LIFETIME_DAYS = 3650.0

# Prefer sibling cert_rotation_lib when running under /scripts/runtime
try:
    from scripts.runtime import cert_rotation_lib as crl
except ImportError:
    import cert_rotation_lib as crl  # type: ignore


def _lifetime_warn_days(lifetime_days: float) -> float:
    """Warn band from the Certificates API helper (W2-J cert_bands), not a fixed 21 days."""
    try:
        from sidecar.app.cert_bands import lifetime_band_thresholds
    except ImportError:
        # Rotator image may not have sidecar on PYTHONPATH: same 30% share as cert_bands.
        return float(lifetime_days) * 0.30
    warn, _crit = lifetime_band_thresholds(float(lifetime_days))
    return float(warn)


def _auto_renew_warn_below_days() -> float:
    """Overdue floor for auto-renewed leaves (ROTATE_BEFORE_DAYS minus one check lag)."""
    try:
        from sidecar.app.cert_bands import auto_renew_warn_below_days
    except ImportError:
        rotate = 7.0
        raw = (os.getenv("ROTATE_BEFORE_DAYS") or "").strip()
        if raw:
            try:
                v = float(raw)
                if v > 0:
                    rotate = v
            except ValueError:
                pass
        interval = 1800.0
        raw_i = (os.getenv("CHECK_INTERVAL_SECONDS") or "").strip()
        if raw_i:
            try:
                v = float(raw_i)
                if v >= 0:
                    interval = v
            except ValueError:
                pass
        return rotate - (interval / 86400.0)
    return float(auto_renew_warn_below_days())


def _cert_lifetime_days(cert: x509.Certificate) -> float:
    not_after = crl.certificate_not_after_utc(cert)
    not_before = getattr(cert, "not_valid_before_utc", None)
    if not_before is None:
        naive = cert.not_valid_before
        if naive.tzinfo is None:
            not_before = naive.replace(tzinfo=dt.timezone.utc)
        else:
            not_before = naive
    return max(1.0, (not_after - not_before).total_seconds() / 86400.0)


def load_pem_cert(path: Path) -> x509.Certificate:
    return crl.load_first_leaf_cert(path)


def fingerprint_sha256(cert: x509.Certificate) -> str:
    digest = cert.fingerprint(hashes.SHA256())
    return ":".join(f"{b:02X}" for b in digest)


def _cn(cert: x509.Certificate) -> str:
    try:
        attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if attrs:
            return str(attrs[0].value)
    except Exception:
        pass
    return ""


def leaf_warn_days(*, lifetime_days: float | None = None) -> float:
    """Warn band for status (F-148). Override with LEAF_WARN_DAYS.

    When ``lifetime_days`` is omitted, the inspection leaf is auto-renewed: warn means
    renewal is overdue (cert_bands overdue floor), so the 9-to-7-day band stays healthy.
    When ``lifetime_days`` is passed (non-auto / share-of-lifetime callers), use 30% of
    that lifetime.
    """
    raw = (os.getenv("LEAF_WARN_DAYS") or os.getenv("_LEAF_WARN_DAYS") or "").strip()
    if raw:
        try:
            value = float(raw)
            if value > 0:
                return value
        except ValueError:
            pass
    if lifetime_days is not None:
        life = float(lifetime_days)
        if life <= 0:
            life = float(_DEFAULT_LEAF_VALID_DAYS)
        return _lifetime_warn_days(life)
    return _auto_renew_warn_below_days()

def leaf_valid_days() -> int:
    """Default leaf issue lifetime. Override with LEAF_VALID_DAYS."""
    raw = (os.getenv("LEAF_VALID_DAYS") or "").strip()
    if raw:
        try:
            value = int(raw)
            if value >= 1:
                return value
        except ValueError:
            pass
    return _DEFAULT_LEAF_VALID_DAYS


def admin_ui_valid_days() -> int:
    """Admin UI HTTPS leaf lifetime (browser maximum). Override with ADMIN_UI_VALID_DAYS."""
    raw = (os.getenv("ADMIN_UI_VALID_DAYS") or "").strip()
    if raw:
        try:
            value = int(raw)
            if 1 <= value <= 397:
                return value
        except ValueError:
            pass
    return _DEFAULT_ADMIN_UI_VALID_DAYS


def _component_health(*, present: bool, days_left: float | None, warn_days: float) -> str:
    if not present:
        return "missing"
    left = float(days_left or 0)
    if left > warn_days:
        return "healthy"
    return "approaching_expiry"


def cert_meta(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"present": False, "path": str(path)}
    cert = load_pem_cert(path)
    not_after = crl.certificate_not_after_utc(cert)
    days = crl.days_to_expiry(not_after)
    pem = path.read_text(encoding="utf-8")
    # Prefer first cert only for CA download (not chain)
    return {
        "present": True,
        "path": str(path),
        "subject_cn": _cn(cert),
        "fingerprint_sha256": fingerprint_sha256(cert),
        "not_after": not_after.isoformat(),
        "days_left": round(days, 3),
        "lifetime_days": round(_cert_lifetime_days(cert), 3),
        "pem": pem if "BEGIN CERTIFICATE" in pem else "",
    }


def read_status(*, ca_cert: Path, leaf_cert: Path, warn_days: float | None = None) -> dict[str, Any]:
    """Status with per-component bands (F-148): CA vs CA lifetime; leaf vs overdue floor."""
    leaf_warn = float(leaf_warn_days() if warn_days is None else warn_days)
    valid = leaf_valid_days()
    ca = cert_meta(ca_cert)
    leaf = cert_meta(leaf_cert)
    # Strip PEM from nested status for compact JSON (download endpoint serves PEM)
    ca_pub = {k: v for k, v in ca.items() if k != "pem"}
    leaf_pub = {k: v for k, v in leaf.items() if k != "pem"}
    if ca.get("present"):
        ca_life = float(ca.get("lifetime_days") or _DEFAULT_CA_LIFETIME_DAYS)
        ca_warn = _lifetime_warn_days(ca_life)
    else:
        ca_warn = leaf_warn
    ca_health = _component_health(
        present=bool(ca.get("present")),
        days_left=ca.get("days_left"),  # type: ignore[arg-type]
        warn_days=ca_warn,
    )
    leaf_health = _component_health(
        present=bool(leaf.get("present")),
        days_left=leaf.get("days_left"),  # type: ignore[arg-type]
        warn_days=leaf_warn,
    )
    ca_pub["health"] = ca_health
    leaf_pub["health"] = leaf_health
    warnings: list[str] = []
    if ca_health == "approaching_expiry":
        warnings.append("ca_expiring")
    if leaf_health == "approaching_expiry":
        warnings.append("leaf_expiring")
    overall = "healthy" if not warnings else "approaching_expiry"
    return {
        "ca": ca_pub,
        "leaf": leaf_pub,
        "warnings": warnings,
        "health": overall,
        "warn_days": leaf_warn,
        "leaf_valid_days": valid,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }


def ca_pem_only(ca_cert: Path) -> str:
    """Return first PEM certificate block (public CA only)."""
    data = ca_cert.read_bytes()
    text = data.decode("utf-8", errors="replace")
    begin = "-----BEGIN CERTIFICATE-----"
    end = "-----END CERTIFICATE-----"
    i = text.find(begin)
    j = text.find(end, i)
    if i < 0 or j < 0:
        raise FileNotFoundError(f"No certificate PEM in {ca_cert}")
    return text[i : j + len(end)].strip() + "\n"
