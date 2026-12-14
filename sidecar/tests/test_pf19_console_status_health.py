"""W2-PF19 / proof attempt 6 N1: console health merge for expiry vs non-expiry.

Expiry verdicts from the certificate manager (``healthy``,
``approaching_expiry`` under LEAF_WARN_DAYS=21) are replaced by the sidecar
expiry band. Non-expiry verdicts (``unhealthy``, ``missing``) are kept so a
stale ca-issued console leaf cannot read as healthy.
"""

from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from sidecar.app import certificates as certs_mod

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt.admin_ui import (  # noqa: E402
    CERT_SOURCE_CA,
    CERT_SOURCE_MARKER,
    admin_ui_status_dict,
    certificate_config,
)
from certmgmt.ca_store import read_status  # noqa: E402
from certmgmt.crypto import generate_ca_pem, issue_leaf_pem  # noqa: E402

MGMT_IP = "192.0.2.10"


def _enrich(component: str, *, health: str | None, days_left: float, source: str | None = "ca-issued"):
    body: dict = {
        "leaf_valid_days": 30,
        "warnings": [],
        component: {"present": True, "days_left": days_left},
    }
    if health is not None:
        body[component]["health"] = health
    if component == "admin_ui" and source is not None:
        body[component]["source"] = source
    if component == "ca":
        body[component]["lifetime_days"] = 3650.0
    return certs_mod._enrich_status_payload(body)


def test_admin_ui_manager_unhealthy_survives_ok_expiry_band() -> None:
    """QA N1: manager unhealthy + plenty of days left must stay unhealthy."""
    out = _enrich("admin_ui", health="unhealthy", days_left=300.0, source="ca-issued")
    assert out["admin_ui"]["expiry_band"] == "ok"
    assert out["admin_ui"]["health"] == "unhealthy"


def test_leaf_and_ca_unhealthy_not_upgraded_by_ok_band() -> None:
    for key in ("leaf", "ca"):
        out = _enrich(key, health="unhealthy", days_left=300.0 if key == "leaf" else 3000.0)
        assert out[key]["expiry_band"] == "ok", key
        assert out[key]["health"] == "unhealthy", key


def test_healthy_manager_worsened_by_warn_band() -> None:
    # Non-auto admin UI: 100 of 397 days is the warn share band.
    out = _enrich("admin_ui", health="healthy", days_left=100.0, source="imported")
    assert out["admin_ui"]["expiry_band"] == "warn"
    assert out["admin_ui"]["health"] == "approaching_expiry"


def test_manager_approaching_expiry_replaced_by_ok_band() -> None:
    """Manager LEAF_WARN_DAYS=21 approaching_expiry is an expiry verdict; band decides."""
    out = _enrich("admin_ui", health="approaching_expiry", days_left=300.0, source="ca-issued")
    assert out["admin_ui"]["expiry_band"] == "ok"
    assert out["admin_ui"]["health"] == "healthy"


def test_missing_manager_health_is_not_healthy_when_band_ok() -> None:
    """Before: band ok alone set health=healthy. Safer: unknown is not healthy."""
    out = _enrich("admin_ui", health=None, days_left=300.0, source="ca-issued")
    assert out["admin_ui"]["expiry_band"] == "ok"
    assert out["admin_ui"]["health"] != "healthy"
    assert out["admin_ui"]["health"] == "unhealthy"


def test_manager_missing_component_survives_ok_band() -> None:
    out = _enrich("admin_ui", health="missing", days_left=300.0, source="ca-issued")
    assert out["admin_ui"]["expiry_band"] == "ok"
    assert out["admin_ui"]["health"] == "missing"


def _issue_aged_leaf_pem(
    domain: str,
    ca_cert: Path,
    ca_key: Path,
    *,
    lifetime_days: int,
    days_left: int,
    ip_sans: list[str] | None = None,
) -> str:
    """Issue a leaf whose notAfter is ``days_left`` from now over a fixed lifetime."""
    ca = x509.load_pem_x509_certificate(ca_cert.read_bytes())
    key = serialization.load_pem_private_key(ca_key.read_bytes(), password=None)
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.timezone.utc)
    not_before = now - dt.timedelta(days=lifetime_days - days_left)
    not_after = now + dt.timedelta(days=days_left)
    sans: list[x509.GeneralName] = [x509.DNSName(domain)]
    for ip in ip_sans or []:
        sans.append(x509.IPAddress(__import__("ipaddress").ip_address(ip)))
    cert = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.COUNTRY_NAME, "DZ"),
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AI-SWG Dynamic Cert"),
                    x509.NameAttribute(NameOID.COMMON_NAME, domain),
                ]
            )
        )
        .issuer_name(ca.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(private_key=key, algorithm=hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")


def test_manager_read_status_15d_leaf_becomes_healthy_after_enrich(tmp_path: Path) -> None:
    """(a) Real ca_store.read_status: 30-day leaf, 15 days left → enrich healthy."""
    ca_pem, ca_key_pem = generate_ca_pem("PF19 Leaf CA", key_size=2048)
    ca_crt = tmp_path / "ca.crt"
    ca_key = tmp_path / "ca.key"
    ca_crt.write_text(ca_pem, encoding="utf-8")
    ca_key.write_text(ca_key_pem, encoding="utf-8")
    leaf_crt = tmp_path / "server.crt"
    leaf_crt.write_text(
        _issue_aged_leaf_pem("swg.local", ca_crt, ca_key, lifetime_days=30, days_left=15),
        encoding="utf-8",
    )

    status = read_status(ca_cert=ca_crt, leaf_cert=leaf_crt, warn_days=21.0)
    assert 14.0 <= float(status["leaf"]["days_left"]) <= 16.0
    assert status["leaf"]["health"] == "approaching_expiry"
    assert status["ca"]["health"] == "healthy"
    assert "leaf_expiring" in status["warnings"]

    out = certs_mod._enrich_status_payload(status)
    assert out["leaf"]["expiry_band"] == "ok"
    assert out["leaf"]["health"] == "healthy"
    assert "leaf_expiring" not in out["warnings"]
    assert out["health"] == "healthy"


def test_manager_admin_ui_stale_ca_issued_stays_unhealthy(tmp_path: Path) -> None:
    """(b) admin_ui_status_dict: leaf not signed by live CA, many days left → unhealthy."""
    certs = tmp_path / "certs"
    certs.mkdir()
    old_pem, old_key = generate_ca_pem("Old CA", key_size=2048)
    new_pem, new_key = generate_ca_pem("New CA", key_size=2048)
    ca_crt, ca_key = certs / "ca.crt", certs / "ca.key"
    ca_crt.write_text(old_pem, encoding="utf-8")
    ca_key.write_text(old_key, encoding="utf-8")
    leaf, leaf_key = issue_leaf_pem(
        MGMT_IP, ca_crt, ca_key, ip_sans=[MGMT_IP], validity_days=300
    )
    admin_crt = certs / "admin-ui.crt"
    admin_key = certs / "admin-ui.key"
    admin_crt.write_text(leaf, encoding="utf-8")
    admin_key.write_text(leaf_key, encoding="utf-8")
    (certs / CERT_SOURCE_MARKER).write_text(CERT_SOURCE_CA + "\n", encoding="utf-8")
    # Live CA is now a different one; leaf still has many days left.
    ca_crt.write_text(new_pem, encoding="utf-8")
    ca_key.write_text(new_key, encoding="utf-8")

    cfg = certificate_config("https", MGMT_IP, str(admin_crt), str(admin_key))
    cfg["ca_cert"] = ca_crt
    meta = admin_ui_status_dict(cfg)
    assert meta["health"] == "unhealthy"
    assert float(meta["days_left"]) > 100.0

    out = certs_mod._enrich_status_payload(
        {"leaf_valid_days": 30, "warnings": [], "admin_ui": meta}
    )
    assert out["admin_ui"]["expiry_band"] == "ok"
    assert out["admin_ui"]["health"] == "unhealthy"


def test_manager_admin_ui_missing_stays_missing(tmp_path: Path) -> None:
    """(c) admin_ui_status_dict with no certificate file → missing survives enrich."""
    certs = tmp_path / "certs"
    certs.mkdir()
    ca_pem, ca_key_pem = generate_ca_pem("Missing Admin CA", key_size=2048)
    ca_crt = certs / "ca.crt"
    ca_key = certs / "ca.key"
    ca_crt.write_text(ca_pem, encoding="utf-8")
    ca_key.write_text(ca_key_pem, encoding="utf-8")
    admin_crt = certs / "admin-ui.crt"
    admin_key = certs / "admin-ui.key"
    # Intentionally do not create the cert/key files.
    cfg = certificate_config("https", MGMT_IP, str(admin_crt), str(admin_key))
    cfg["ca_cert"] = ca_crt
    meta = admin_ui_status_dict(cfg)
    assert meta["health"] == "missing"
    assert meta["present"] is False

    out = certs_mod._enrich_status_payload(
        {
            "leaf_valid_days": 30,
            "warnings": [],
            # days_left absent; enrich still attaches a band from defaults/0.
            "admin_ui": dict(meta),
        }
    )
    assert out["admin_ui"]["health"] == "missing"
