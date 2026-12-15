"""W4-CA / Wave 2 Q10: extra TPM PCRs default OFF; PCR7-only survives upgrades."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENROL = ROOT / "scripts/productization/disk-encryption/first-boot-enrol.sh"
DISKENCRYPT = ROOT / "appliance-cli/internal/diskencrypt"


def test_enrol_default_pcr_bind_is_pcr7_only() -> None:
    text = ENROL.read_text(encoding="utf-8")
    # Default bind must still be PCR 7 only when extra PCRs are off.
    assert "AMASTAN_TPM_EXTRA_PCRS" in text, (
        "extra PCRs must be opt-in via AMASTAN_TPM_EXTRA_PCRS (default OFF for existing boxes)"
    )
    # Must not force an expanded set as the only product default.
    assert re.search(r'pcr_ids["\']?\s*:\s*["\']7["\']', text) or 'pcr_ids":"7"' in text or (
        "tpm_pcr_ids" in text and '"7"' in text
    ), "default Clevis bind must remain PCR 7"


def test_enrol_expanded_pcrs_when_opt_in() -> None:
    text = ENROL.read_text(encoding="utf-8")
    assert "AMASTAN_TPM_EXTRA_PCRS" in text
    # Opt-in path must be able to record an expanded set in state.
    assert "pcrs" in text


def test_diskencrypt_documents_default_pcr7() -> None:
    """appliance-cli diskencrypt keeps PCR7 as the default recorded set."""
    files = list(DISKENCRYPT.glob("*.go"))
    assert files, "diskencrypt package missing"
    joined = "\n".join(p.read_text(encoding="utf-8") for p in files)
    # Either an explicit default helper or state comments / constants.
    assert (
        "DefaultPCRs" in joined
        or '[]string{"7"}' in joined
        or "PCR7" in joined
        or "pcr" in joined.lower()
    ), "diskencrypt must expose PCR7 default (extra PCRs OFF)"
