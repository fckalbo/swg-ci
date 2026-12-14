"""W3-K round 3: CTO rulings — manage-realm, Pilot CA CN hold, selftest cert bands."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROBE = ROOT / "sidecar/app/selftest/probe.py"
CRYPTO = ROOT / "scripts/runtime/certmgmt/crypto.py"
BOOTSTRAP = ROOT / "scripts/appliance/stack-prepare/tls-bootstrap.py"
CONFIGURE = ROOT / "scripts/identity/keycloak_configure_ai_swg.py"


def test_selftest_probe_uses_cert_bands_not_fixed_21() -> None:
    """F-148 / CTO r3: selftest must not pin CERT_WARN_DAYS = 21; use cert_bands / ca_store."""
    text = PROBE.read_text(encoding="utf-8")
    assert "CERT_WARN_DAYS = 21" not in text, (
        "selftest must drop the fixed 21-day warn; use leaf overdue + CA 30% lifetime"
    )
    assert (
        "cert_bands" in text
        or "auto_renew_warn_below_days" in text
        or "lifetime_band_thresholds" in text
    ), "selftest certificate check must take warn bands from cert_bands"


def test_crypto_default_cn_is_pilot_ca_wave4_hold() -> None:
    """P-a waits for Wave 4: default CA CN stays AI-SWG Pilot CA."""
    text = CRYPTO.read_text(encoding="utf-8")
    assert re.search(
        r'def generate_ca_pem\(\s*common_name:\s*str\s*=\s*"AI-SWG Pilot CA"',
        text,
    ), "generate_ca_pem default CN must be AI-SWG Pilot CA until Wave 4"
    # Codesign guard may still accept Amastan prefix (ready for Wave 4).
    assert "Amastan appliance CA" in text


def test_tls_bootstrap_issues_pilot_ca_not_box_named_cn() -> None:
    text = BOOTSTRAP.read_text(encoding="utf-8")
    assert "Amastan appliance CA — " not in text
    assert "AI-SWG Pilot CA" in text or "generate_ca_pem()" in text


def test_directory_client_want_includes_manage_realm() -> None:
    text = CONFIGURE.read_text(encoding="utf-8")
    m = re.search(
        r"want\s*=\s*(\([^)]+\))",
        text[text.find("ensure_directory_client") :],
    )
    assert m, "ensure_directory_client must define want = (...roles...)"
    import ast

    want = ast.literal_eval(m.group(1))
    assert "manage-realm" in want
