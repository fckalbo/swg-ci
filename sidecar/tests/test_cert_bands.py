"""W2-J: cert expiry bands — auto-renew overdue vs lifetime share (cross-layer)."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

from sidecar.app import cert_bands as bands
from sidecar.app.notifications import query as query_mod

ROOT = Path(__file__).resolve().parents[2]
ALERT_RULES = ROOT / "monitoring" / "prometheus" / "alert-rules.yml"
CERT_EXPIRY_JS = ROOT / "admin-ui" / "src" / "features" / "system" / "lib" / "certExpiry.js"

# CTO table: same days_left for a 30-day leaf and a 397-day Admin UI certificate.
_AUTO_DAYS = (300, 119, 39, 9, 7, 6, 3, 1)
_AUTO_EXPECTED = {
    300: "ok",
    119: "ok",
    39: "ok",
    9: "ok",
    7: "ok",  # renewal due but not yet overdue after check lag
    6: "warn",
    3: "critical",
    1: "critical",
}


def _js_band(days_left: float, *, lifetime: float, auto_renewed: bool) -> str:
    """Evaluate the console helper the same way the Admin UI does."""
    href = CERT_EXPIRY_JS.resolve().as_uri()
    script = f"""
import {{ certExpiryTone }} from {href!r};
const tone = certExpiryTone({days_left}, {{
  lifetimeDays: {lifetime},
  autoRenewed: {str(auto_renewed).lower()},
}});
process.stdout.write(String(tone));
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=str(ROOT / "admin-ui"),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    return proc.stdout.strip()


def _alert_expr_text(name: str) -> str:
    text = ALERT_RULES.read_text(encoding="utf-8")
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if line.strip() == f"- alert: {name}":
            start = i
            break
    assert start is not None, name
    expr_lines: list[str] = []
    in_expr = False
    for line in lines[start + 1 :]:
        if line.startswith("      - alert:") or line.startswith("  - name:"):
            break
        stripped = line.strip()
        if stripped.startswith("expr:"):
            rest = stripped[len("expr:") :].strip()
            if rest == "|":
                in_expr = True
                continue
            return rest
        if in_expr:
            if stripped.startswith("for:") or stripped.startswith("labels:"):
                break
            expr_lines.append(stripped)
    assert expr_lines, name
    return " ".join(expr_lines)


def _prom_thresholds() -> dict[str, float]:
    """Parse auto-renew absolute day thresholds (inspection leaf + Admin UI auto path)."""
    out: dict[str, float] = {}
    for name in (
        "CertificateExpiryWarning",
        "CertificateExpiryCritical",
        "AdminUICertificateExpiryWarning",
        "AdminUICertificateExpiryCritical",
    ):
        expr = _alert_expr_text(name)
        # Prefer the overdue floor / critical absolute (ignore lifetime * 0.30 shares).
        m = re.search(r"(?:<=|<)\s*(6\.979166666666667|3)\b", expr)
        if not m:
            m = re.search(r"(?:<=|<)\s*([0-9]+(?:\.[0-9]+)?)", expr)
        assert m, f"no day threshold in {name}: {expr}"
        out[name] = float(m.group(1))
    return out


@pytest.mark.parametrize("lifetime", [30.0, 397.0])
@pytest.mark.parametrize("days_left", list(_AUTO_DAYS))
def test_auto_renew_band_table_python(lifetime: float, days_left: float) -> None:
    expected = _AUTO_EXPECTED[int(days_left)]
    assert (
        bands.cert_expiry_band(days_left, lifetime_days=lifetime, auto_renewed=True) == expected
    )
    # query re-exports the same helper
    assert (
        query_mod.cert_expiry_band(days_left, lifetime_days=lifetime, auto_renewed=True)
        == expected
    )


@pytest.mark.parametrize("lifetime", [30.0, 397.0])
@pytest.mark.parametrize("days_left", list(_AUTO_DAYS))
def test_auto_renew_band_table_console(lifetime: float, days_left: float) -> None:
    expected = _AUTO_EXPECTED[int(days_left)]
    assert _js_band(days_left, lifetime=lifetime, auto_renewed=True) == expected


def test_cross_layer_table_matches_prometheus() -> None:
    """One table drives Python, console, and Prometheus absolute thresholds."""
    warn_below = bands.auto_renew_warn_below_days()
    critical = bands.auto_renew_critical_days()
    prom = _prom_thresholds()

    for lifetime in (30.0, 397.0):
        for days_left in _AUTO_DAYS:
            expected = _AUTO_EXPECTED[int(days_left)]
            py = bands.cert_expiry_band(days_left, lifetime_days=lifetime, auto_renewed=True)
            js = _js_band(days_left, lifetime=lifetime, auto_renewed=True)
            assert py == expected, (lifetime, days_left, py)
            assert js == expected, (lifetime, days_left, js)

            # Prometheus cut-offs must classify the same sample days.
            leaf_warn = prom["CertificateExpiryWarning"]
            leaf_crit = prom["CertificateExpiryCritical"]
            admin_warn = prom["AdminUICertificateExpiryWarning"]
            admin_crit = prom["AdminUICertificateExpiryCritical"]
            assert leaf_warn == pytest.approx(warn_below, abs=1e-6)
            assert admin_warn == pytest.approx(warn_below, abs=1e-6)
            assert leaf_crit == pytest.approx(critical, abs=1e-6)
            assert admin_crit == pytest.approx(critical, abs=1e-6)

            def _prom_band(days: float, warn_t: float, crit_t: float) -> str:
                if days <= crit_t:
                    return "critical"
                if days < warn_t:
                    return "warn"
                return "ok"

            assert _prom_band(days_left, leaf_warn, leaf_crit) == expected
            assert _prom_band(days_left, admin_warn, admin_crit) == expected


def test_non_auto_keeps_lifetime_shares() -> None:
    """CA / operator-supplied: warn at 30% left, critical at 10%."""
    assert bands.cert_expiry_band(119, lifetime_days=397, auto_renewed=False) == "warn"
    assert bands.cert_expiry_band(39.7, lifetime_days=397, auto_renewed=False) == "critical"
    assert bands.cert_expiry_band(9, lifetime_days=30, auto_renewed=False) == "warn"
    assert bands.cert_expiry_band(3, lifetime_days=30, auto_renewed=False) == "critical"
    assert bands.cert_expiry_band(29.9, lifetime_days=30, auto_renewed=False) == "ok"


def test_fresh_auto_renewed_leaf_not_critical() -> None:
    assert bands.cert_expiry_band(29.9, lifetime_days=30, auto_renewed=True) == "ok"
    assert bands.cert_expiry_band(397.0, lifetime_days=397, auto_renewed=True) == "ok"


def test_leaf_warn_days_reconciled_to_auto_renew_floor() -> None:
    """Historic LEAF_WARN_DAYS=21 must not remain the Admin API warn source of truth."""
    from sidecar.app import certificates as certs_mod

    assert certs_mod._leaf_warn_days() == pytest.approx(bands.auto_renew_warn_below_days(), abs=1e-9)
