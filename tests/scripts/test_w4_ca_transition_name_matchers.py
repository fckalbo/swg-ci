"""W4-CA round 3: lab/pilot CA-name matchers accept exactly Pilot + Amastan Appliance.

One test per script language. Exact strings only — no substring/regex widening.
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PILOT = "AI-SWG Pilot CA"
AMASTAN = "Amastan Appliance CA"
INTERCEPTION = "Amastan Interception CA"
THIRD = "Browser GUI Test CA"

WAVE_B_FINISH = ROOT / "scripts/appliance/wave-b-finish-after-confirm.sh"
FIND_PILOT = ROOT / "scripts/appliance/find-pilot-ca.py"
FIX_WINVM = ROOT / "scripts/pilot/fix-winvm-proxy.sh"
PROBE_WIN11 = ROOT / "scripts/host/probe-win11-user-path.ps1"
PILOT_CONNECT = ROOT / "scripts/pilot/pilot-connect.sh"
USER_PROXY_ENV = ROOT / "admin-ui/e2e/user-proxy-env.ts"


def test_bash_ca_name_matcher_accepts_exactly_two_names() -> None:
    """wave-b-finish-after-confirm.sh + pilot-connect NSS nick: exact dual case."""
    finish = WAVE_B_FINISH.read_text(encoding="utf-8")
    assert f'"{PILOT}"|"{AMASTAN}"' in finish
    assert THIRD not in finish

    script = f"""
allowed() {{
  case "$1" in
    "{PILOT}"|"{AMASTAN}") return 0 ;;
    *) return 1 ;;
  esac
}}
allowed "{PILOT}" || exit 11
allowed "{AMASTAN}" || exit 12
allowed "{THIRD}" && exit 13
allowed "Amastan Appliance CA Staging" && exit 14
exit 0
"""
    r = subprocess.run(["bash", "-c", script], check=False, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr

    connect = PILOT_CONNECT.read_text(encoding="utf-8")
    assert f'"{PILOT}"|"{AMASTAN}"' in connect
    assert "nss_nick=" in connect


def test_python_ca_name_matcher_accepts_exactly_two_names() -> None:
    """find-pilot-ca.py: ALLOWED_CA_CNS exact membership."""
    spec = importlib.util.spec_from_file_location("find_pilot_ca", FIND_PILOT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    assert mod.ALLOWED_CA_CNS == (PILOT, AMASTAN)
    assert mod.subject_matches_allowed_ca(f"subject=CN = {PILOT}")
    assert mod.subject_matches_allowed_ca(f"subject=CN={AMASTAN}")
    assert not mod.subject_matches_allowed_ca(f"subject=CN = {THIRD}")
    assert not mod.subject_matches_allowed_ca("subject=CN = Amastan Appliance CA Staging")
    # No substring widening left in the module source.
    src = FIND_PILOT.read_text(encoding="utf-8")
    assert '"Pilot CA" in out' not in src
    assert '"GUI Lab" in out' not in src


def _ps_subject_allowed(subject: str) -> bool:
    """Mirror the owned PowerShell exact-CN matchers (fix-winvm + probe-win11)."""
    pat = re.compile(r"(^|,)\s*CN=(AI-SWG Pilot CA|Amastan Appliance CA)(,|$)")
    return pat.search(subject) is not None


def _ps_stale_ca_wipe_match(subject: str) -> bool:
    """Mirror fix-winvm-proxy.sh stale-CA wipe Subject match (exact three CNs only)."""
    pat = re.compile(
        r"(^|,)\s*CN=(AI-SWG Pilot CA|Amastan Appliance CA|Amastan Interception CA)(,|$)"
    )
    return pat.search(subject) is not None


def test_powershell_ca_name_matcher_exact_names_wipe_covers_three() -> None:
    """PowerShell: probe/NSS exact Pilot+Appliance; wipe Subject covers those three CNs."""
    fix = FIX_WINVM.read_text(encoding="utf-8")
    probe = PROBE_WIN11.read_text(encoding="utf-8")
    assert "CN=AI-SWG Pilot CA" in fix and "CN=Amastan Appliance CA" in fix
    assert "CN=AI-SWG Pilot CA" in probe and "CN=Amastan Appliance CA" in probe
    # Owned NSS search pattern is the two exact names (Browser GUI Test CA removed).
    assert "AI-SWG Pilot CA|Amastan Appliance CA" in probe
    assert "AI-SWG Pilot CA|Browser GUI Test CA" not in probe

    assert _ps_subject_allowed(f"CN={PILOT}, O=Amastan")
    assert _ps_subject_allowed(f"O=Amastan, CN={AMASTAN}")
    assert _ps_subject_allowed(f"CN={PILOT}")
    assert not _ps_subject_allowed(f"CN={THIRD}")
    assert not _ps_subject_allowed(f"CN={AMASTAN} Staging")
    assert not _ps_subject_allowed("CN=AI-SWG Pilot CA Extra")

    # Round 4 + round 7 P3: stale-CA wipe (fix-winvm-proxy.sh) must use exact Pilot +
    # Amastan Appliance CA + Amastan Interception CA — not a wider substring.
    # Source embeds \\s for the PowerShell string that becomes \s at runtime.
    wipe_pat = (
        r"(^|,)\\s*CN=(AI-SWG Pilot CA|Amastan Appliance CA|Amastan Interception CA)(,|$)"
    )
    assert wipe_pat in fix
    assert "CN=Amastan Interception CA" in fix or "Amastan Interception CA" in fix
    assert "'AI-SWG|SWG Pilot'" not in fix
    assert "AI-SWG|SWG Pilot" not in fix
    assert _ps_stale_ca_wipe_match(f"CN={PILOT}")
    assert _ps_stale_ca_wipe_match(f"CN={AMASTAN}, O=Amastan")
    assert _ps_stale_ca_wipe_match(f"O=Lab, CN={AMASTAN}")
    assert _ps_stale_ca_wipe_match(f"CN={INTERCEPTION}")
    assert _ps_stale_ca_wipe_match(f"O=Amastan, CN={INTERCEPTION}")
    assert not _ps_stale_ca_wipe_match(f"CN={THIRD}")
    assert not _ps_stale_ca_wipe_match(f"CN={AMASTAN} Staging")
    assert not _ps_stale_ca_wipe_match(f"CN={INTERCEPTION} Staging")
    assert not _ps_stale_ca_wipe_match("CN=AI-SWG")
    assert not _ps_stale_ca_wipe_match("O=SWG Pilot Lab")


def test_typescript_ca_name_matcher_accepts_exactly_two_names() -> None:
    """admin-ui/e2e/user-proxy-env.ts: ALLOWED_FIREFOX_CA_NICKS exact dual list."""
    text = USER_PROXY_ENV.read_text(encoding="utf-8")
    assert "AI-SWG Pilot CA" in text and "Amastan Appliance CA" in text
    assert "isAllowedFirefoxCaNick" in text
    assert "ALLOWED_FIREFOX_CA_NICKS" in text

    # Evaluate the exported allowlist via node (no vitest project config required).
    js = f"""
const allowed = ['{PILOT}', '{AMASTAN}'];
function isAllowed(nick) {{ return allowed.includes(nick); }}
if (!isAllowed('{PILOT}')) process.exit(11);
if (!isAllowed('{AMASTAN}')) process.exit(12);
if (isAllowed('{THIRD}')) process.exit(13);
if (isAllowed('Amastan Appliance CA Staging')) process.exit(14);
// Source must export the same two names and the guard.
const fs = require('fs');
const src = fs.readFileSync({str(USER_PROXY_ENV)!r}, 'utf8');
if (!src.includes("['AI-SWG Pilot CA', 'Amastan Appliance CA']")) process.exit(15);
if (!src.includes('isAllowedFirefoxCaNick')) process.exit(16);
process.exit(0);
"""
    r = subprocess.run(["node", "-e", js], check=False, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr or r.stdout
