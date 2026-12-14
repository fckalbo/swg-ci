"""V3 Phase 1 — DLP pattern registry and Luhn validator unit tests."""

from __future__ import annotations

import pytest

from sidecar.app.dlp.patterns import (
    dz_rib_key_valid,
    fr_rib_key_valid,
    rib_key_97,
    siren_valid,
    siret_valid,
    AWS_ACCESS_KEY_REGEX,
    PCI_PAN_REGEX,
    US_SSN_REGEX,
    compile_tenant_custom_indicators,
    find_cloud_secret_matches,
    find_pci_pan_matches,
    find_ssn_matches,
    is_valid_us_ssn,
    is_valid_us_ssn_area,
    luhn_check,
    scan_text,
)

# Well-known Luhn-valid test PAN (Visa); never use in production traffic.
_VALID_TEST_PAN = "4111111111111111"
_VALID_TEST_PAN_FORMATTED = "4111-1111-1111-1111"
_INVALID_LUHN_PAN = "4111111111111112"

_OPENSSH_BLOCK = (
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAA\n"
    "-----END OPENSSH PRIVATE KEY-----"
)

_AWS_SAMPLE = "AKIAIOSFODNN7EXAMPLE"


def test_luhn_accepts_valid_credit_card() -> None:
    """Structurally valid PAN with correct check digit passes Luhn."""
    assert luhn_check(_VALID_TEST_PAN) is True
    assert luhn_check(_VALID_TEST_PAN_FORMATTED) is True
    assert luhn_check("4111 1111 1111 1111") is True


def test_luhn_rejects_invalid_check_digit() -> None:
    """Regex may match, but bad check digit must fail Luhn post-filter."""
    assert luhn_check(_INVALID_LUHN_PAN) is False
    assert PCI_PAN_REGEX.search(_INVALID_LUHN_PAN) is not None
    assert find_pci_pan_matches(f"order ref {_INVALID_LUHN_PAN} end") == []


def test_pci_pan_regex_and_luhn_pipeline() -> None:
    """Valid card passes both regex match and Luhn confirmation."""
    text = f"payment card {_VALID_TEST_PAN_FORMATTED} please process"
    hits = find_pci_pan_matches(text)
    assert len(hits) == 1
    assert hits[0].signature_id == "PCI_PAN_LUHN"
    assert hits[0].matched_text == _VALID_TEST_PAN_FORMATTED


def test_ssn_valid_format_fires() -> None:
    """True SSN-shaped value with valid area code produces a hit."""
    ssn = "212-55-1234"
    assert is_valid_us_ssn_area("212") is True
    assert is_valid_us_ssn(ssn) is True
    hits = find_ssn_matches(f"employee ssn: {ssn}")
    assert len(hits) == 1
    assert hits[0].signature_id == "US_SSN"


def test_ssn_invalid_area_codes_rejected() -> None:
    """Area codes 000, 666, and 900–999 are fast-rejected."""
    assert is_valid_us_ssn_area("000") is False
    assert is_valid_us_ssn_area("666") is False
    assert is_valid_us_ssn_area("900") is False
    assert is_valid_us_ssn_area("999") is False

    for bad in ("000-12-3456", "666-12-3456", "900-12-3456"):
        assert US_SSN_REGEX.search(bad) is not None
        assert is_valid_us_ssn(bad) is False
        assert find_ssn_matches(bad) == []


def test_openssh_private_key_block_detected() -> None:
    """Multi-line OpenSSH PEM header block triggers CLOUD_SECRET signature."""
    hits = find_cloud_secret_matches(_OPENSSH_BLOCK)
    ids = {h.signature_id for h in hits}
    assert "OPENSSH_PRIVATE_KEY" in ids


def test_aws_access_key_detected() -> None:
    """AWS AKIA access key format is recognized."""
    assert AWS_ACCESS_KEY_REGEX.search(_AWS_SAMPLE) is not None
    hits = find_cloud_secret_matches(f"key={_AWS_SAMPLE}")
    assert any(h.signature_id == "AWS_ACCESS_KEY_ID" for h in hits)


def test_corporate_traffic_no_false_positives() -> None:
    """Benign corporate strings and random numbers do not alert."""
    benign_samples = [
        "CONFIDENTIAL meeting notes for Q3 planning — no payment data.",
        "Order ID 1234567890123456 shipped today.",  # 16 digits, fails Luhn
        "Contact support at extension 4321.",
        "Revenue target $4,500,000 for FY2026.",
        "The project code is AKIA-not-a-real-key-format.",
        "",
    ]
    for sample in benign_samples:
        hits = scan_text(sample, tenant_id="global")
        assert hits == [], f"unexpected DLP hit in: {sample!r} -> {hits}"


def test_tenant_custom_indicator_acme() -> None:
    """Tenant stub loads ACME confidential tag and matches exactly."""
    patterns = compile_tenant_custom_indicators(tenant_id="t-acme")
    assert any("ACME INTERNAL" in p.name for p in patterns)

    text = "Document header: CONFIDENTIAL - ACME INTERNAL — do not forward."
    hits = scan_text(text, tenant_id="t-acme")
    assert len(hits) == 1
    assert hits[0].signature_id.startswith("CUSTOM_t-acme")


def test_luhn_rejects_non_digit_payload() -> None:
    """Non-numeric residue after separator strip fails closed."""
    assert luhn_check("4111-1111-111X-1111") is False
    assert luhn_check("") is False
    assert luhn_check("abc") is False


@pytest.mark.parametrize(
    "pan",
    [
        "4242424242424242",
        "378282246310005",  # 15-digit Amex test shape
    ],
)
def test_additional_luhn_valid_shapes(pan: str) -> None:
    """Additional known-valid Luhn numbers pass."""
    assert luhn_check(pan) is True


def _luhn_ok(s: str) -> bool:
    t = sum((int(c) * 2 - 9 if int(c) * 2 > 9 else int(c) * 2) if i % 2 else int(c) for i, c in enumerate(reversed(s)))
    return t % 10 == 0


def _luhn_complete(p: str) -> str:
    return next(p + d for d in "0123456789" if _luhn_ok(p + d))


def test_rib_key_97_worked_examples():
    assert rib_key_97("001230123456789") == 38          # research §1 synthetic: bank 001, agency 00123, account 0123456789
    assert rib_key_97("999990012345678") == 3           # RIP of CCP 0012345678 (research §2)
    assert rib_key_97("20041010050500013M026") == 6     # SWIFT registry FR example FR1420041010050500013M02606
    assert rib_key_97("300060000112345678901") == 89    # BBAN of FR76 3000 6000 0112 3456 7890 189


def test_rib_key_letters_follow_the_table():
    for letters, digit in (("AJ", "1"), ("BKS", "2"), ("CLT", "3"), ("DMU", "4"), ("ENV", "5"),
                           ("FOW", "6"), ("GPX", "7"), ("HQY", "8"), ("IRZ", "9")):
        for c in letters:
            assert rib_key_97("3000600001000000000" + c + "0") == rib_key_97("3000600001000000000" + digit + "0")


def test_rib_key_refuses_other_input():
    assert rib_key_97("") is None and rib_key_97("12 34") is None and rib_key_97("12a4") is None


def test_dz_rib_key_valid():
    assert dz_rib_key_valid("00100123012345678938") and dz_rib_key_valid("00799999001234567803")
    assert dz_rib_key_valid("00200123012345678938")       # another bank code, same key (S2: bank code excluded)
    assert not dz_rib_key_valid("00100123012345678939")
    assert not dz_rib_key_valid("0010012301234567893") and not dz_rib_key_valid("0010012301234567893x")


def test_fr_rib_key_valid():
    assert fr_rib_key_valid("30006000011234567890189") and fr_rib_key_valid("20041010050500013M02606")
    assert not fr_rib_key_valid("30006000011234567890188") and not fr_rib_key_valid("3000600001123456789018")
    assert not fr_rib_key_valid("2004101005050001 3M0260")


def test_siren_and_siret():
    siren = _luhn_complete("73282932")
    assert siren_valid(siren) and not siren_valid(siren[:-1] + str((int(siren[-1]) + 1) % 10))
    assert siret_valid(_luhn_complete(siren + "0001"))
    bad = siren[:-1] + str((int(siren[-1]) + 1) % 10)
    assert not siret_valid(_luhn_complete(bad + "0001"))   # a valid 14-digit Luhn whose SIREN part fails
    assert not siren_valid("12345678") and not siret_valid("1234567890123")


def test_check_keys_never_raise_on_hostile_input():
    for bad in ("1" * 5000, "A" * 5000, "", "\n", "\u0661\u0662" * 10):
        assert rib_key_97(bad) is None
    assert rib_key_97("1" * 65) is None
    hostile = (None, "", "\n", "\u0660" * 20, "\u0660" * 9, "\u0660" * 14, "\u0660" * 23, "0" * 5000, "A" * 5000)
    for fn in (dz_rib_key_valid, fr_rib_key_valid, siren_valid, siret_valid):
        for bad in hostile:
            assert fn(bad) is False
    assert not dz_rib_key_valid("00100123012345678938\n") and not siren_valid(siren_valid.__name__ and "732829320\n")
