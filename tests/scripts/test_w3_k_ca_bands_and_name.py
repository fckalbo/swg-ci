"""W3-K F-147 / F-148 / P-a: CA warn band, days-to-expiry gauge name, new-install CA name."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CERTMGMT = ROOT / "scripts/runtime/certmgmt"
RUNTIME = ROOT / "scripts/runtime"


def test_ca_store_has_no_21_day_constant() -> None:
    text = (CERTMGMT / "ca_store.py").read_text(encoding="utf-8")
    assert "_DEFAULT_LEAF_WARN_DAYS" not in text, "F-148: 21-day constant must go"
    assert "cert_bands" in text or "lifetime_band" in text, (
        "F-148: ca_store must take its warn band from the Certificates API helper"
    )


def test_cert_rotation_daemon_exports_ca_days_gauge() -> None:
    text = (RUNTIME / "cert_rotation_daemon.py").read_text(encoding="utf-8")
    assert re.search(r'["\']swg_ca_days_to_expiry["\']', text), (
        "F-147: exact gauge name swg_ca_days_to_expiry"
    )


def test_new_install_ca_default_name_wave4() -> None:
    """Wave 4: new installs mint Amastan Appliance CA; Pilot is not a generate_ca_pem default."""
    crypto = (CERTMGMT / "crypto.py").read_text(encoding="utf-8")
    bootstrap = (ROOT / "scripts/appliance/stack-prepare/tls-bootstrap.py").read_text(encoding="utf-8")
    assert 'common_name: str = "Amastan Appliance CA"' in crypto, (
        "Wave 4: generate_ca_pem default must be Amastan Appliance CA"
    )
    assert 'common_name: str = "AI-SWG Pilot CA"' not in crypto, (
        "Wave 4: AI-SWG Pilot CA must not be a default anywhere in crypto.py"
    )
    assert "Amastan appliance CA — " not in bootstrap, (
        "Wave 4 hold: tls-bootstrap must not put the box name into the CA CN"
    )
    # Code path (not comments): first boot mints appliance CA + separate interception CA.
    assert 'common_name="Amastan Appliance CA"' in bootstrap
    assert 'common_name="Amastan Interception CA"' in bootstrap
    assert 'd / "ca.crt"' in bootstrap and 'd / "ca.key"' in bootstrap
    assert 'bump_dir / "ca.crt"' in bootstrap and 'bump_dir / "ca.key"' in bootstrap


def test_ca_alert_rule_fragment_exists() -> None:
    """F-147: warning rule fragment (live alert-rules.yml is owned by W2-PF26)."""
    frag = ROOT / "monitoring/prometheus/alert-rules-w3k-ca.yml"
    assert frag.is_file(), "W3-K owns alert-rules-w3k-ca.yml for the CA warning rule"
    text = frag.read_text(encoding="utf-8")
    assert "swg_ca_days_to_expiry" in text
    assert "CACertificateExpiryWarning" in text
