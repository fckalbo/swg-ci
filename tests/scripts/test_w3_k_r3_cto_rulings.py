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


def test_crypto_default_cn_is_amastan_appliance_ca_wave4() -> None:
    """Wave 4: default CA CN is Amastan Appliance CA."""
    text = CRYPTO.read_text(encoding="utf-8")
    assert re.search(
        r'def generate_ca_pem\(\s*common_name:\s*str\s*=\s*"Amastan Appliance CA"',
        text,
    ), "generate_ca_pem default CN must be Amastan Appliance CA"
    # Codesign guard may still accept Amastan prefix (ready for Wave 4).
    assert "Amastan appliance CA" in text


def test_tls_bootstrap_issues_amastan_appliance_and_interception_ca_wave4() -> None:
    text = BOOTSTRAP.read_text(encoding="utf-8")
    assert "Amastan appliance CA — " not in text
    # Code path (not comments): appliance CA + separate interception CA, distinct paths.
    assert 'common_name="Amastan Appliance CA"' in text
    assert 'common_name="Amastan Interception CA"' in text
    assert 'd / "ca.crt"' in text and 'd / "ca.key"' in text
    assert 'bump_dir / "ca.crt"' in text and 'bump_dir / "ca.key"' in text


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
