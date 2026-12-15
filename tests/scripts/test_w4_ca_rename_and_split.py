"""W4-CA: new-install CA rename + interception/control-plane split (Wave 2 Q9).

Failing tests first. Wave-4-hold CN tests (test_w3_k_ca_bands_and_name.py,
test_w3_k_r3_cto_rulings.py) are NOT edited here — founder approves those line changes.
"""

from __future__ import annotations

import ast
import importlib.util
import re
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
CERTMGMT = ROOT / "scripts/runtime/certmgmt"
CRYPTO = CERTMGMT / "crypto.py"
BOOTSTRAP = ROOT / "scripts/runtime/bootstrap_appliance_tls.py"
TLS_BOOTSTRAP = ROOT / "scripts/appliance/stack-prepare/tls-bootstrap.py"
ISSUE_CODESIGN = ROOT / "scripts/appliance/issue-lab-codesign-leaf.sh"
SIGN_PES = ROOT / "scripts/appliance/sign-windows-pes.sh"
WAVE_B_STAGE = ROOT / "scripts/appliance/wave-b-stage-pilot-ca.sh"
WAVE_B_CONFIRM = ROOT / "scripts/appliance/wave-b-confirm-pilot-ca.sh"

APPLIANCE_CN = "Amastan Appliance CA"
INTERCEPTION_CN = "Amastan Interception CA"
LEGACY_PILOT_CN = "AI-SWG Pilot CA"


def _load_crypto():
    sys.path.insert(0, str(CERTMGMT.parent))
    from certmgmt import crypto  # noqa: E402

    return crypto


def test_generate_ca_pem_default_cn_is_amastan_appliance_ca():
    """Acceptance 1: generate_ca_pem default CN is exactly Amastan Appliance CA."""
    crypto = _load_crypto()
    pem, _key = crypto.generate_ca_pem(valid_days=30, key_size=2048)
    cert = x509.load_pem_x509_certificate(pem.encode("utf-8"))
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert cn == APPLIANCE_CN, f"default CN must be {APPLIANCE_CN!r}, got {cn!r}"


def test_generate_ca_pem_signature_default_literal():
    text = CRYPTO.read_text(encoding="utf-8")
    assert f'common_name: str = "{APPLIANCE_CN}"' in text, (
        f"generate_ca_pem default literal must be {APPLIANCE_CN!r}"
    )
    assert f'common_name: str = "{LEGACY_PILOT_CN}"' not in text


def test_bootstrap_appliance_tls_default_cn():
    text = BOOTSTRAP.read_text(encoding="utf-8")
    assert f'common_name: str = "{APPLIANCE_CN}"' in text or (
        "generate_ca_pem()" in text and APPLIANCE_CN in text
    ), "bootstrap_appliance_tls must default to Amastan Appliance CA"


def test_bootstrap_appliance_tls_mints_interception_ca_like_product(tmp_path: Path):
    """Review P3: lab bootstrap mints Amastan Interception CA when tls-bump/ exists
    (same contract as tls-bootstrap.py:95-114)."""
    text = BOOTSTRAP.read_text(encoding="utf-8")
    assert INTERCEPTION_CN in text, (
        "bootstrap_appliance_tls must mint Amastan Interception CA like product first boot"
    )
    assert "tls-bump" in text

    crypto = _load_crypto()
    # Load bootstrap module and run against a temp certs dir with tls-bump present.
    spec = importlib.util.spec_from_file_location("bootstrap_appliance_tls", BOOTSTRAP)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)

    certs = tmp_path / "certs"
    bump = certs / "tls-bump"
    bump.mkdir(parents=True)
    changed = mod.bootstrap(certs, "swg.local", ["127.0.0.1"], force_ca=True, force_server=True)
    assert changed is True
    bump_crt = bump / "ca.crt"
    assert bump_crt.is_file(), "lab bootstrap must write certs/tls-bump/ca.crt"
    pem = bump_crt.read_text(encoding="utf-8")
    cert = x509.load_pem_x509_certificate(pem.encode("utf-8"))
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert cn == INTERCEPTION_CN, f"tls-bump CA CN must be {INTERCEPTION_CN!r}, got {cn!r}"
    appliance = x509.load_pem_x509_certificate((certs / "ca.crt").read_bytes())
    appliance_cn = appliance.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert appliance_cn == APPLIANCE_CN
    assert pem != (certs / "ca.crt").read_text(encoding="utf-8"), (
        "interception CA must be distinct from the appliance CA"
    )
    assert hasattr(crypto, "INTERCEPTION_CA_CN")


def test_tls_bootstrap_issues_amastan_appliance_ca_not_pilot():
    text = TLS_BOOTSTRAP.read_text(encoding="utf-8")
    assert f'common_name="{APPLIANCE_CN}"' in text, (
        "tls-bootstrap must mint Amastan Appliance CA on new installs"
    )
    assert f'common_name="{LEGACY_PILOT_CN}"' not in text, (
        "tls-bootstrap must not still hardcode AI-SWG Pilot CA"
    )


def test_tls_bootstrap_mints_separate_interception_ca():
    """Q9: interception CA is distinct from the appliance/control-plane CA."""
    text = TLS_BOOTSTRAP.read_text(encoding="utf-8")
    assert INTERCEPTION_CN in text, (
        "tls-bootstrap must mint a separate Amastan Interception CA for TLS bump"
    )
    assert "tls-bump" in text


def test_crypto_documents_which_ca_issues_which_leaf():
    text = CRYPTO.read_text(encoding="utf-8")
    assert "Amastan Appliance CA" in text
    assert "Interception" in text or "interception" in text
    assert "8443" in text or "control-plane" in text or "control plane" in text


def test_codesign_accepts_amastan_appliance_ca(tmp_path: Path):
    crypto = _load_crypto()
    pem, key = crypto.generate_ca_pem(common_name=APPLIANCE_CN, valid_days=30, key_size=2048)
    ca_crt = tmp_path / "ca.crt"
    ca_key = tmp_path / "ca.key"
    ca_crt.write_text(pem)
    ca_key.write_text(key)
    leaf, _ = crypto.issue_codesign_leaf_pem(ca_crt, ca_key)
    assert "BEGIN CERTIFICATE" in leaf
    cert = x509.load_pem_x509_certificate(leaf.encode("utf-8"))
    assert cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == APPLIANCE_CN


def test_codesign_still_accepts_legacy_pilot_ca(tmp_path: Path):
    crypto = _load_crypto()
    pem, key = crypto.generate_ca_pem(common_name=LEGACY_PILOT_CN, valid_days=30, key_size=2048)
    ca_crt = tmp_path / "ca.crt"
    ca_key = tmp_path / "ca.key"
    ca_crt.write_text(pem)
    ca_key.write_text(key)
    leaf, _ = crypto.issue_codesign_leaf_pem(ca_crt, ca_key)
    assert "BEGIN CERTIFICATE" in leaf


def test_codesign_still_rejects_random_cn(tmp_path: Path):
    crypto = _load_crypto()
    pem, key = crypto.generate_ca_pem(common_name="Evil Corp Root", valid_days=30, key_size=2048)
    ca_crt = tmp_path / "ca.crt"
    ca_key = tmp_path / "ca.key"
    ca_crt.write_text(pem)
    ca_key.write_text(key)
    with pytest.raises(ValueError, match="refuse codesign"):
        crypto.issue_codesign_leaf_pem(ca_crt, ca_key)


def test_lab_codesign_script_accepts_amastan_appliance_ca():
    text = ISSUE_CODESIGN.read_text(encoding="utf-8")
    assert APPLIANCE_CN in text, "issue-lab-codesign-leaf.sh must accept Amastan Appliance CA"
    # Must not only accept Pilot.
    assert "Amastan Appliance CA" in text


def test_sign_windows_pes_accepts_amastan_appliance_ca():
    text = SIGN_PES.read_text(encoding="utf-8")
    assert APPLIANCE_CN in text, "sign-windows-pes.sh must accept Amastan Appliance CA issuer"


def test_wave_b_stage_confirm_use_amastan_appliance_ca():
    stage = WAVE_B_STAGE.read_text(encoding="utf-8")
    confirm = WAVE_B_CONFIRM.read_text(encoding="utf-8")
    assert APPLIANCE_CN in stage
    assert APPLIANCE_CN in confirm
    assert f'--common-name "{LEGACY_PILOT_CN}"' not in stage


def test_appliance_and_interception_constants_exported():
    crypto = _load_crypto()
    assert getattr(crypto, "APPLIANCE_CA_CN", None) == APPLIANCE_CN
    assert getattr(crypto, "INTERCEPTION_CA_CN", None) == INTERCEPTION_CN
    assert getattr(crypto, "LEGACY_PILOT_CA_CN", None) == LEGACY_PILOT_CN


def _load_tls_bootstrap_module(name: str = "tls_bootstrap_w4"):
    """Load product first-boot tls-bootstrap.py (mirrors /scripts/runtime on PATH)."""
    sys.path.insert(0, str(CERTMGMT.parent))
    spec = importlib.util.spec_from_file_location(name, TLS_BOOTSTRAP)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _run_tls_bootstrap_main(mod, certs_dir: Path, data_ip: str = "10.213.0.2") -> int:
    """Invoke product main() against a temp certs root (uses existing --certs-dir)."""
    old_argv = sys.argv
    try:
        sys.argv = [
            "tls-bootstrap.py",
            "--certs-dir",
            str(certs_dir),
            "--data-ip",
            data_ip,
            "--mgmt-ip",
            "",
        ]
        return mod.main()
    finally:
        sys.argv = old_argv


def test_tls_bootstrap_certs_dir_default_unchanged():
    """--certs-dir already exists; default must stay /certs (no box behaviour change)."""
    text = TLS_BOOTSTRAP.read_text(encoding="utf-8")
    assert 'default=Path("/certs")' in text, (
        "tls-bootstrap --certs-dir default must remain Path('/certs')"
    )


def test_existing_pilot_ca_kept_on_bootstrap_rerun(tmp_path: Path):
    """Existing Pilot CA is not silently regenerated; rotation is dual-CA only.

    Runs the product first-boot entry (main()) against a temp certs root that
    already holds a Pilot pair — not a hollow load-and-assert on untouched files.
    """
    crypto = _load_crypto()
    certs = tmp_path / "certs"
    certs.mkdir()
    bump = certs / "tls-bump"
    bump.mkdir()
    pem, key = crypto.generate_ca_pem(common_name=LEGACY_PILOT_CN, valid_days=30, key_size=2048)
    ca_crt = certs / "ca.crt"
    ca_key = certs / "ca.key"
    ca_crt.write_text(pem, encoding="utf-8")
    ca_key.write_text(key, encoding="utf-8")
    before_crt = ca_crt.read_bytes()
    before_key = ca_key.read_bytes()

    mod = _load_tls_bootstrap_module()
    assert _run_tls_bootstrap_main(mod, certs) == 0

    assert ca_crt.read_bytes() == before_crt, "ca.crt bytes must be unchanged after main()"
    assert ca_key.read_bytes() == before_key, "ca.key bytes must be unchanged after main()"
    cert = x509.load_pem_x509_certificate(ca_crt.read_bytes())
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert cn == LEGACY_PILOT_CN, f"CN must stay {LEGACY_PILOT_CN!r}, got {cn!r}"

    # Lab bootstrap path: same contract without --force-ca.
    spec2 = importlib.util.spec_from_file_location("bootstrap_appliance_tls_w4", BOOTSTRAP)
    assert spec2 and spec2.loader
    mod2 = importlib.util.module_from_spec(spec2)
    sys.modules[spec2.name] = mod2
    spec2.loader.exec_module(mod2)
    mod2.bootstrap(certs, "swg.local", ["127.0.0.1"], force_ca=False, force_server=False)
    assert ca_crt.read_bytes() == before_crt
    assert ca_key.read_bytes() == before_key
    cert2 = x509.load_pem_x509_certificate(ca_crt.read_bytes())
    assert cert2.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == LEGACY_PILOT_CN


def test_tls_bootstrap_mints_appliance_and_interception_on_empty_root(tmp_path: Path):
    """Behavioural proof behind the source-literal hold asserts: empty root → two CAs."""
    certs = tmp_path / "certs"
    certs.mkdir()
    (certs / "tls-bump").mkdir()  # stack-prepare layout; mint runs only when dir exists

    mod = _load_tls_bootstrap_module("tls_bootstrap_w4_mint")
    assert _run_tls_bootstrap_main(mod, certs) == 0

    ca_crt = certs / "ca.crt"
    ca_key = certs / "ca.key"
    bump_crt = certs / "tls-bump" / "ca.crt"
    bump_key = certs / "tls-bump" / "ca.key"
    assert ca_crt.is_file() and ca_key.is_file()
    assert bump_crt.is_file() and bump_key.is_file()

    appliance = x509.load_pem_x509_certificate(ca_crt.read_bytes())
    interception = x509.load_pem_x509_certificate(bump_crt.read_bytes())
    appliance_cn = appliance.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    interception_cn = interception.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert appliance_cn == APPLIANCE_CN
    assert interception_cn == INTERCEPTION_CN

    appliance_key = ca_key.read_bytes()
    interception_key = bump_key.read_bytes()
    assert appliance_key != interception_key, "appliance and interception keys must differ"
    assert ca_key.stat().st_mode & 0o777 == 0o600, f"ca.key mode must be 0600, got {oct(ca_key.stat().st_mode)}"
    assert bump_key.stat().st_mode & 0o777 == 0o600, (
        f"tls-bump/ca.key mode must be 0600, got {oct(bump_key.stat().st_mode)}"
    )


def test_codesign_guard_accepts_pilot_and_amastan_prefixes_only(tmp_path: Path):
    """Transition: codesign accepts legacy Pilot and Amastan prefixes; refuses anything else."""
    crypto = _load_crypto()

    def _issue(cn: str):
        pem, key = crypto.generate_ca_pem(common_name=cn, valid_days=30, key_size=2048)
        crt = tmp_path / f"{cn.replace(' ', '_')}.crt"
        keyp = tmp_path / f"{cn.replace(' ', '_')}.key"
        crt.write_text(pem)
        keyp.write_text(key)
        return crypto.issue_codesign_leaf_pem(crt, keyp)

    leaf, _ = _issue(LEGACY_PILOT_CN)
    assert "BEGIN CERTIFICATE" in leaf
    leaf, _ = _issue(APPLIANCE_CN)
    assert "BEGIN CERTIFICATE" in leaf
    # Historical lowercase Amastan prefix (codesign-ready before the exact rename).
    leaf, _ = _issue("Amastan appliance CA — labbox")
    assert "BEGIN CERTIFICATE" in leaf
    with pytest.raises(ValueError, match="refuse codesign"):
        _issue("Evil Corp Root")
    with pytest.raises(ValueError, match="refuse codesign"):
        _issue(INTERCEPTION_CN)
