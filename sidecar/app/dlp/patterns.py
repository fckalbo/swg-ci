"""Built-in DLP signature catalog, Luhn validation, and tenant custom indicators."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

PatternCategory = Literal["pci", "pii", "secret", "custom", "identity"]
PatternSeverity = Literal["critical", "high", "medium", "low"]
PatternAction = Literal["block", "alert", "log"]
PatternChannel = Literal["web", "email", "endpoint"]

# ---------------------------------------------------------------------------
# Structural regex matrices (compiled once at import)
# ---------------------------------------------------------------------------

PCI_PAN_REGEX = re.compile(
    r"\b(?:"
    r"(?:4\d{3}|5[1-5]\d{2}|6(?:011|5\d{2})|3[47]\d{2})"
    r"[-\s.]?"
    r")?"
    r"(?:\d{4}[-\s.]?){3}\d{1,4}\b",
    re.MULTILINE,
)

US_SSN_REGEX = re.compile(
    r"\b(\d{3})-(\d{2})-(\d{4})\b",
    re.MULTILINE,
)

AWS_ACCESS_KEY_REGEX = re.compile(r"\b(AKIA[0-9A-Z]{16})\b")

AWS_SECRET_KEY_REGEX = re.compile(
    r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])",
)

OPENSSH_PRIVATE_KEY_REGEX = re.compile(
    r"-----BEGIN OPENSSH PRIVATE KEY-----[\s\S]{0,8192}?-----END OPENSSH PRIVATE KEY-----",
    re.MULTILINE,
)

GENERIC_PEM_PRIVATE_KEY_REGEX = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----[\s\S]{0,16384}?-----END (?:RSA |EC |DSA )?PRIVATE KEY-----",
    re.MULTILINE,
)

# IBAN: 2-letter country + 2 check digits + BBAN (up to 30 alphanumerics).
IBAN_REGEX = re.compile(
    r"\b([A-Z]{2}\d{2}[A-Z0-9]{11,30})\b",
    re.IGNORECASE,
)

# Algerian national ID (CIN) — biometric card commonly 18 digits.
DZ_CIN_REGEX = re.compile(r"\b(\d{18})\b")

# Algerian tax ID (NIF) — typically 15 digits.
DZ_NIF_REGEX = re.compile(r"\b(\d{15})\b")

# Algerian social security (NSS / CNAS) — 10–12 digits with optional spaces.
DZ_NSS_REGEX = re.compile(r"\b(\d{2}[\s-]?\d{2}[\s-]?\d{2}[\s-]?\d{2}[\s-]?\d{2,4})\b")

# French NIR (numéro de sécurité sociale) — 13 body digits + 2 key.
FR_NIR_REGEX = re.compile(
    r"\b([12]\s?\d{2}\s?(?:0[1-9]|1[0-2]|3[0-9]|4[0-2]|[2][0-9])\s?\d{2}\s?\d{3}\s?\d{3}\s?\d{2})\b"
)

# Example tenant indicator stubs (Phase 1 local helper; Redis/Mongo merge in Phase 2).
TENANT_CUSTOM_INDICATOR_STUBS: dict[str, list[str]] = {
    "t-acme": [
        "CONFIDENTIAL - ACME INTERNAL",
        "ACME INTERNAL USE ONLY",
    ],
    "global": [],
}

_KNOWN_TEST_SSNS = frozenset(
    {
        "078-05-1120",  # Woolworth wallet ad
        "219-09-9999",
        "123-45-6789",  # SSA invalid example (reserved for advertising)
    }
)


@dataclass(frozen=True)
class DlpMatch:
    """A confirmed pattern hit after post-validation."""

    signature_id: str
    matched_text: str
    start: int
    end: int


@dataclass(frozen=True)
class DlpPattern:
    """Pattern definition schema (V3 spec §4.2)."""

    id: str
    name: str
    category: PatternCategory
    regex: re.Pattern[str]
    channels: frozenset[str] = field(default_factory=lambda: frozenset({"web", "email"}))
    severity: PatternSeverity = "high"
    action: PatternAction = "block"
    post_validators: tuple[str, ...] = ()
    max_matches_per_scan: int = 10
    enabled: bool = True


def luhn_check(card_number: str) -> bool:
    """Verify a PAN via Mod-10 (Luhn) after stripping separators.

    Returns False when the payload is not all digits (after cleanup) or the
    checksum does not validate — allowing the pipeline to drop regex false positives.
    """
    cleaned = re.sub(r"[\s.\-]", "", card_number or "")
    if not cleaned or not cleaned.isdigit():
        return False
    if len(cleaned) < 13 or len(cleaned) > 19:
        return False

    nums = [int(c) for c in cleaned]
    checksum = 0
    parity = len(nums) % 2
    for i, digit in enumerate(nums):
        if i % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def is_valid_us_ssn_area(area: str) -> bool:
    """Fast-reject invalid SSA area codes (000, 666, 900–999)."""
    if len(area) != 3 or not area.isdigit():
        return False
    code = int(area)
    if code == 0 or code == 666:
        return False
    if 900 <= code <= 999:
        return False
    return True


def is_valid_us_ssn(ssn: str) -> bool:
    """Validate US SSN structure beyond the regex (area, group, serial rules)."""
    m = US_SSN_REGEX.search(ssn)
    if not m:
        return False
    area, group, serial = m.group(1), m.group(2), m.group(3)
    if not is_valid_us_ssn_area(area):
        return False
    if group == "00":
        return False
    if serial == "0000":
        return False
    if ssn in _KNOWN_TEST_SSNS:
        return False
    return True


def reject_known_test_ssns(ssn: str) -> bool:
    """Post-validator hook: True when the SSN should be treated as a real hit."""
    return is_valid_us_ssn(ssn)


def iban_mod97(iban: str) -> bool:
    """ISO 13616 IBAN check: rearrange and require mod-97 == 1."""
    raw = re.sub(r"[\s\-]", "", (iban or "")).upper()
    if len(raw) < 15 or len(raw) > 34:
        return False
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]+", raw):
        return False
    rearranged = raw[4:] + raw[:4]
    numeric = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    try:
        return int(numeric) % 97 == 1
    except ValueError:
        return False


def is_valid_dz_cin(value: str) -> bool:
    """Algerian CIN: exactly 18 digits, reject all-zero / trivial runs."""
    digits = re.sub(r"\D", "", value or "")
    if len(digits) != 18 or not digits.isdigit():
        return False
    if digits == "0" * 18 or len(set(digits)) == 1:
        return False
    return True


def is_valid_dz_nif(value: str) -> bool:
    """Algerian NIF: 15 digits, reject trivial runs."""
    digits = re.sub(r"\D", "", value or "")
    if len(digits) != 15 or not digits.isdigit():
        return False
    if digits == "0" * 15 or len(set(digits)) == 1:
        return False
    return True


def is_valid_dz_nss(value: str) -> bool:
    """Algerian NSS/CNAS: 10–12 digits after separator strip."""
    digits = re.sub(r"\D", "", value or "")
    if len(digits) < 10 or len(digits) > 12:
        return False
    if digits == "0" * len(digits) or len(set(digits)) == 1:
        return False
    return True


def fr_nir_key_valid(nir: str) -> bool:
    """French NIR: 13-digit body + 2-digit key where key = 97 - (body % 97)."""
    digits = re.sub(r"\D", "", nir or "")
    if len(digits) != 15:
        return False
    body, key = digits[:13], digits[13:]
    # Corsica department letters historically mapped; digit-only body for v1.
    if not body.isdigit() or not key.isdigit():
        return False
    if body[0] not in ("1", "2"):
        return False
    expected = 97 - (int(body) % 97)
    return int(key) == expected


# Letter-to-digit table of the French/Algerian RIB key (A/J=1 ... I/R/Z=9).
_RIB_LETTER_DIGITS = {
    c: str(d)
    for d, letters in enumerate(("AJ", "BKS", "CLT", "DMU", "ENV", "FOW", "GPX", "HQY", "IRZ"), start=1)
    for c in letters
}
_RIB_CHARS_RE = re.compile(r"[0-9A-Z]+")
_DIGITS_RE = {n: re.compile(r"[0-9]{%d}" % n) for n in (9, 14, 20)}
_FR_RIB_RE = re.compile(r"[0-9]{10}[0-9A-Z]{11}[0-9]{2}")


def rib_key_97(chars: str) -> int | None:
    """RIB key 97 - ((N * 100) mod 97), always in 1..97, for [0-9A-Z]+ input (else None).

    Sources:
    - Banque d'Algerie, Instruction n°62-94 portant « identification bancaire »,
      28 Sep 1994, Appendice I-a (key = 97 - ((agency || account) * 100 mod 97),
      bank code excluded, letter table):
      https://www.bank-of-algeria.dz/stoodroa/2021/03/instruction6294.pdf
    - Banque d'Algerie, Instruction n°06-2004 portant identification bancaire,
      02 Aug 2004, arts. 3-5 (20 digits = bank 3, agency 5, account 10, key 2;
      key by "la methode Modulo 97"):
      https://www.bank-of-algeria.dz/stoodroa/2021/03/instruction062004.pdf
    - France: DGFiP, Cahier des Charges TIPSEPA et Talon 2 lignes, v1.4 of
      19/11/2019, section C.3 "Modalite de calcul des cles", p.32/67, CLE 4:
      http://web.archive.org/web/20250917083928/https://www.collectivites-locales.gouv.fr/files/migration/vd_cc_tip_sepa_et_talon_v1.4_.pdf
    - France: CFONB, « Le nouveau Releve d'Identite Bancaire », March 2001,
      section 1 Le RIB (5-5-11-2):
      http://web.archive.org/web/20221207222322/https://www.cfonb.org/fichiers/20140124103020_8_4_RIB_Le_nouveau_Releve_d_Identite_Bancaire_2001_03.pdf
    """
    if not isinstance(chars, str) or len(chars) > 64 or not _RIB_CHARS_RE.fullmatch(chars):
        return None
    n = 0
    for c in "".join(_RIB_LETTER_DIGITS.get(c, c) for c in chars):
        n = (n * 10 + int(c)) % 97
    return 97 - (n * 100 % 97)


def dz_rib_key_valid(rib: str) -> bool:
    """Algerian RIB: 20 digits, key (last 2) = rib_key_97(agency || account); bank code not in the key.

    Sources: Banque d'Algerie Instruction n°06-2004 (02 Aug 2004), arts. 3-5, layout and
    "methode Modulo 97": https://www.bank-of-algeria.dz/stoodroa/2021/03/instruction062004.pdf
    and Instruction n°62-94 (28 Sep 1994), Appendice I-a, the key formula:
    https://www.bank-of-algeria.dz/stoodroa/2021/03/instruction6294.pdf
    The 2004 annex is not in the published PDF, so the 62-94 method is applied to the
    06-2004 layout (research plan4-official-sources §1, corroborated on public samples).
    """
    if not isinstance(rib, str) or not _DIGITS_RE[20].fullmatch(rib):
        return False
    return int(rib[18:]) == rib_key_97(rib[3:18])


def fr_rib_key_valid(rib: str) -> bool:
    """French RIB BBAN: 10 digits (bank+branch) + 11 [0-9A-Z] account + 2-digit key.

    Sources: DGFiP, Cahier des Charges TIPSEPA et Talon 2 lignes, v1.4 of 19/11/2019,
    section C.3 "Modalite de calcul des cles", p.32/67, CLE 4 (cle RIB):
    http://web.archive.org/web/20250917083928/https://www.collectivites-locales.gouv.fr/files/migration/vd_cc_tip_sepa_et_talon_v1.4_.pdf
    and CFONB, « Le nouveau Releve d'Identite Bancaire », March 2001, section 1 Le RIB (5-5-11-2):
    http://web.archive.org/web/20221207222322/https://www.cfonb.org/fichiers/20140124103020_8_4_RIB_Le_nouveau_Releve_d_Identite_Bancaire_2001_03.pdf
    """
    if not isinstance(rib, str) or not _FR_RIB_RE.fullmatch(rib):
        return False
    return int(rib[21:]) == rib_key_97(rib[:21])


def _luhn_ok(digits: str) -> bool:
    """Luhn over a digit string of any length (luhn_check refuses fewer than 13 digits)."""
    total = 0
    for i, c in enumerate(reversed(digits)):
        d = int(c)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def siren_valid(siren: str) -> bool:
    """SIREN: 9 digits with a Luhn check digit.

    Sources: INSEE definition of SIRET (structure), https://www.insee.fr/fr/metadonnees/definition/c1841 ;
    INSEE Pole SIRENE Diffusion, « Calcul des SIREN et des SIRET » (refers to the INSEE note of
    1 Mar 2000, "cle 1-2" Luhn), third-party copy:
    https://cxrp.newrest.eu/xrppro/hlp/qualiac/fr/ode/annexes/anx_parametres_ode1.doc
    """
    return isinstance(siren, str) and bool(_DIGITS_RE[9].fullmatch(siren)) and _luhn_ok(siren)


def siret_valid(siret: str) -> bool:
    """SIRET: 14 digits, Luhn over all 14 and a valid SIREN prefix.

    Sources: INSEE definitions SIRET c1841 (https://www.insee.fr/fr/metadonnees/definition/c1841)
    and NIC c1981 (https://www.insee.fr/en/metadonnees/definition/c1981), structure; the Luhn
    method is from the INSEE note « Calcul des SIREN et des SIRET », third-party copy:
    https://cxrp.newrest.eu/xrppro/hlp/qualiac/fr/ode/annexes/anx_parametres_ode1.doc
    The La Poste branch (SIREN 356000000), which has its own rule, is not implemented.
    """
    if not isinstance(siret, str) or not _DIGITS_RE[14].fullmatch(siret):
        return False
    return _luhn_ok(siret) and siren_valid(siret[:9])


def _extract_pci_digit_run(matched: str) -> str:
    return re.sub(r"[\s.\-]", "", matched)


def find_pci_pan_matches(text: str, *, max_matches: int = 10) -> list[DlpMatch]:
    """Return PCI PAN hits that pass Luhn validation."""
    out: list[DlpMatch] = []
    for m in PCI_PAN_REGEX.finditer(text or ""):
        digits = _extract_pci_digit_run(m.group(0))
        if not luhn_check(digits):
            continue
        out.append(
            DlpMatch(
                signature_id="PCI_PAN_LUHN",
                matched_text=m.group(0),
                start=m.start(),
                end=m.end(),
            )
        )
        if len(out) >= max_matches:
            break
    return out


def find_ssn_matches(text: str, *, max_matches: int = 10) -> list[DlpMatch]:
    """Return US SSN hits that pass area/group/serial validation."""
    out: list[DlpMatch] = []
    for m in US_SSN_REGEX.finditer(text or ""):
        candidate = m.group(0)
        if not reject_known_test_ssns(candidate):
            continue
        out.append(
            DlpMatch(
                signature_id="US_SSN",
                matched_text=candidate,
                start=m.start(),
                end=m.end(),
            )
        )
        if len(out) >= max_matches:
            break
    return out


def find_cloud_secret_matches(text: str, *, max_matches: int = 10) -> list[DlpMatch]:
    """Return cloud credential / private-key PEM hits."""
    out: list[DlpMatch] = []
    body = text or ""

    def _add(signature_id: str, match: re.Match[str]) -> None:
        if len(out) >= max_matches:
            return
        out.append(
            DlpMatch(
                signature_id=signature_id,
                matched_text=match.group(0),
                start=match.start(),
                end=match.end(),
            )
        )

    for m in OPENSSH_PRIVATE_KEY_REGEX.finditer(body):
        _add("OPENSSH_PRIVATE_KEY", m)
    for m in GENERIC_PEM_PRIVATE_KEY_REGEX.finditer(body):
        if any(h.start <= m.start < h.end for h in out):
            continue
        _add("GENERIC_PRIVATE_KEY_PEM", m)
    for m in AWS_ACCESS_KEY_REGEX.finditer(body):
        _add("AWS_ACCESS_KEY_ID", m)
        window = body[m.end() : m.end() + 50]
        secret = AWS_SECRET_KEY_REGEX.search(window)
        if secret:
            _add("AWS_SECRET_KEY_PAIR", secret)

    return out[:max_matches]


def find_iban_matches(text: str, *, max_matches: int = 10) -> list[DlpMatch]:
    """Return IBAN hits that pass ISO 13616 mod-97."""
    out: list[DlpMatch] = []
    for m in IBAN_REGEX.finditer(text or ""):
        candidate = m.group(1)
        if not iban_mod97(candidate):
            continue
        out.append(
            DlpMatch(
                signature_id="IBAN_MOD97",
                matched_text=m.group(0),
                start=m.start(),
                end=m.end(),
            )
        )
        if len(out) >= max_matches:
            break
    return out


def find_dz_identity_matches(text: str, *, max_matches: int = 10) -> list[DlpMatch]:
    """Return Algerian CIN / NIF / NSS hits after structural validation."""
    out: list[DlpMatch] = []
    body = text or ""

    def _add(signature_id: str, match: re.Match[str], ok: bool) -> None:
        if not ok or len(out) >= max_matches:
            return
        out.append(
            DlpMatch(
                signature_id=signature_id,
                matched_text=match.group(0),
                start=match.start(),
                end=match.end(),
            )
        )

    for m in DZ_CIN_REGEX.finditer(body):
        _add("DZ_CIN", m, is_valid_dz_cin(m.group(1)))
    for m in DZ_NIF_REGEX.finditer(body):
        # Prefer longer CIN over overlapping NIF substring when both match.
        if any(h.signature_id == "DZ_CIN" and h.start <= m.start < h.end for h in out):
            continue
        _add("DZ_NIF", m, is_valid_dz_nif(m.group(1)))
    for m in DZ_NSS_REGEX.finditer(body):
        _add("DZ_NSS", m, is_valid_dz_nss(m.group(1)))
    return out[:max_matches]


def find_fr_nir_matches(text: str, *, max_matches: int = 10) -> list[DlpMatch]:
    """Return French NIR hits that pass the official 97-key check."""
    out: list[DlpMatch] = []
    for m in FR_NIR_REGEX.finditer(text or ""):
        candidate = m.group(1)
        if not fr_nir_key_valid(candidate):
            continue
        out.append(
            DlpMatch(
                signature_id="FR_NIR",
                matched_text=m.group(0),
                start=m.start(),
                end=m.end(),
            )
        )
        if len(out) >= max_matches:
            break
    return out


def compile_tenant_custom_indicators(
    indicators: list[str] | None = None,
    *,
    tenant_id: str = "global",
    mongo_patterns: list[DlpPattern] | None = None,
) -> list[DlpPattern]:
    """Compile tenant-defined string indicators and optional Mongo regex rules."""
    raw = indicators if indicators is not None else TENANT_CUSTOM_INDICATOR_STUBS.get(tenant_id, [])
    patterns: list[DlpPattern] = list(mongo_patterns or [])
    for idx, phrase in enumerate(raw):
        phrase = (phrase or "").strip()
        if not phrase:
            continue
        escaped = re.escape(phrase)
        patterns.append(
            DlpPattern(
                id=f"CUSTOM_{tenant_id}_{idx}",
                name=f"Tenant indicator: {phrase[:48]}",
                category="custom",
                regex=re.compile(escaped, re.IGNORECASE | re.MULTILINE),
                severity="high",
                action="block",
                post_validators=(),
            )
        )
    return patterns


def find_custom_indicator_matches(
    text: str,
    patterns: list[DlpPattern],
    *,
    max_matches: int = 10,
) -> list[DlpMatch]:
    """Scan for tenant custom string indicators."""
    out: list[DlpMatch] = []
    body = text or ""
    for pat in patterns:
        if not pat.enabled:
            continue
        for m in pat.regex.finditer(body):
            out.append(
                DlpMatch(
                    signature_id=pat.id,
                    matched_text=m.group(0),
                    start=m.start(),
                    end=m.end(),
                )
            )
            if len(out) >= max_matches:
                return out
    return out


BUILTIN_PATTERNS: tuple[DlpPattern, ...] = (
    DlpPattern(
        id="PCI_PAN_LUHN",
        name="PCI Primary Account Number (Luhn)",
        category="pci",
        regex=PCI_PAN_REGEX,
        severity="critical",
        action="block",
        post_validators=("luhn_check",),
    ),
    DlpPattern(
        id="US_SSN",
        name="US Social Security Number",
        category="pii",
        regex=US_SSN_REGEX,
        severity="critical",
        action="block",
        post_validators=("reject_known_test_ssns",),
    ),
    DlpPattern(
        id="AWS_ACCESS_KEY_ID",
        name="AWS Access Key ID",
        category="secret",
        regex=AWS_ACCESS_KEY_REGEX,
        severity="high",
        action="alert",
    ),
    DlpPattern(
        id="OPENSSH_PRIVATE_KEY",
        name="OpenSSH Private Key Block",
        category="secret",
        regex=OPENSSH_PRIVATE_KEY_REGEX,
        severity="critical",
        action="block",
        post_validators=("pem_structure_valid",),
    ),
    DlpPattern(
        id="GENERIC_PRIVATE_KEY_PEM",
        name="Generic PEM Private Key",
        category="secret",
        regex=GENERIC_PEM_PRIVATE_KEY_REGEX,
        severity="critical",
        action="block",
        post_validators=("pem_structure_valid",),
    ),
    DlpPattern(
        id="IBAN_MOD97",
        name="International Bank Account Number (IBAN)",
        category="pci",
        regex=IBAN_REGEX,
        severity="high",
        action="block",
        post_validators=("iban_mod97",),
    ),
    DlpPattern(
        id="DZ_CIN",
        name="Algerian National ID (CIN)",
        category="identity",
        regex=DZ_CIN_REGEX,
        severity="high",
        action="alert",
        post_validators=("is_valid_dz_cin",),
    ),
    DlpPattern(
        id="DZ_NIF",
        name="Algerian Tax ID (NIF)",
        category="identity",
        regex=DZ_NIF_REGEX,
        severity="high",
        action="alert",
        post_validators=("is_valid_dz_nif",),
    ),
    DlpPattern(
        id="DZ_NSS",
        name="Algerian Social Security (NSS)",
        category="identity",
        regex=DZ_NSS_REGEX,
        severity="high",
        action="alert",
        post_validators=("is_valid_dz_nss",),
    ),
    DlpPattern(
        id="FR_NIR",
        name="French Social Security Number (NIR)",
        category="pii",
        regex=FR_NIR_REGEX,
        severity="critical",
        action="block",
        post_validators=("fr_nir_key_valid",),
    ),
)


def scan_text(
    text: str,
    *,
    tenant_id: str = "global",
    custom_indicators: list[str] | None = None,
    custom_patterns: list[DlpPattern] | None = None,
    max_matches: int = 10,
) -> list[DlpMatch]:
    """Run all built-in validators and tenant custom indicators on a text blob."""
    hits: list[DlpMatch] = []
    hits.extend(find_pci_pan_matches(text, max_matches=max_matches))
    hits.extend(find_ssn_matches(text, max_matches=max_matches))
    hits.extend(find_cloud_secret_matches(text, max_matches=max_matches))
    hits.extend(find_iban_matches(text, max_matches=max_matches))
    hits.extend(find_dz_identity_matches(text, max_matches=max_matches))
    hits.extend(find_fr_nir_matches(text, max_matches=max_matches))
    custom = compile_tenant_custom_indicators(
        custom_indicators,
        tenant_id=tenant_id,
        mongo_patterns=custom_patterns,
    )
    hits.extend(find_custom_indicator_matches(text, custom, max_matches=max_matches))
    return hits[:max_matches]
