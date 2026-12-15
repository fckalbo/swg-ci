"""CA / leaf PEM issuance helpers for Certificate Management.

W4-CA / Wave 2 Q9 — split CAs on new installs:

- **Amastan Appliance CA** (control-plane / appliance root): issues the device
  control-plane leaf on ``:8443``, codesign leaves, and other non-bump server
  leaves. Agents pin this CA for ``:8443`` TLS (not the OS/browser store alone).
- **Amastan Interception CA** (TLS bump / MITM): issues inspected-site leaves
  via the TLS bump. Agents install this CA in the OS/browser trust store.

Existing boxes that still have a single ``AI-SWG Pilot CA`` keep that subject
until an operator stages a rotation; dual-CA staging covers both new roots.
"""

from __future__ import annotations

import datetime as dt
import ipaddress

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

# Browsers accept at most 397 days for publicly trusted TLS server certificates.
ADMIN_UI_MAX_VALID_DAYS = 397

# W4-CA exact common names (do not change without agent verifier updates).
APPLIANCE_CA_CN = "Amastan Appliance CA"
INTERCEPTION_CA_CN = "Amastan Interception CA"
LEGACY_PILOT_CA_CN = "AI-SWG Pilot CA"


def _parse_san(value: str) -> x509.GeneralName:
    value = value.strip()
    try:
        return x509.IPAddress(ipaddress.ip_address(value))
    except ValueError:
        return x509.DNSName(value.lower().rstrip("."))


def _authority_key_id(ca_cert: x509.Certificate) -> x509.AuthorityKeyIdentifier:
    try:
        ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        return x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski)
    except x509.ExtensionNotFound:
        return x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key())


def generate_ca_pem(
    common_name: str = "Amastan Appliance CA",
    valid_days: int = 3650,
    *,
    organization: str | None = "Amastan",
    organizational_unit: str | None = None,
    country: str | None = None,
    key_size: int = 4096,
) -> tuple[str, str]:
    if key_size not in (2048, 4096):
        raise ValueError("key_size must be 2048 or 4096")
    cn = (common_name or "").strip()
    if not cn:
        raise ValueError("common_name is required")
    if len(cn) > 64:
        raise ValueError("common_name must be at most 64 characters")

    name_attrs: list[x509.NameAttribute] = []
    if country:
        cc = country.strip().upper()
        if len(cc) != 2 or not cc.isalpha():
            raise ValueError("country must be a 2-letter code")
        name_attrs.append(x509.NameAttribute(NameOID.COUNTRY_NAME, cc))
    if organization and organization.strip():
        name_attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization.strip()[:64]))
    if organizational_unit and organizational_unit.strip():
        name_attrs.append(
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, organizational_unit.strip()[:64])
        )
    name_attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, cn))

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    subject = issuer = x509.Name(name_attrs)
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=2))
        .not_valid_after(now + dt.timedelta(days=valid_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(private_key=private_key, algorithm=hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    return cert_pem, key_pem


def issue_leaf_pem(
    domain: str,
    ca_cert_path,
    ca_key_path,
    *,
    dns_sans: list[str] | None = None,
    ip_sans: list[str] | None = None,
    validity_days: int = 30,
    organization: str = "AI-SWG Dynamic Cert",
    country: str = "DZ",
) -> tuple[str, str]:
    """Issue leaf+CA chain PEM and PKCS8 private key PEM."""
    from pathlib import Path

    ca_cert_path = Path(ca_cert_path)
    ca_key_path = Path(ca_key_path)
    with ca_cert_path.open("rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())
    with ca_key_path.open("rb") as f:
        ca_key = serialization.load_pem_private_key(f.read(), password=None)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cn = domain.strip()
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, country),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )

    seen: set[str] = set()
    san_entries: list[x509.GeneralName] = []

    def _add(raw: str) -> None:
        name = raw.strip()
        if not name:
            return
        key = name.lower()
        if key in seen:
            return
        seen.add(key)
        san_entries.append(_parse_san(name))

    _add(cn)
    for d in dns_sans or []:
        _add(d)
    for ip in ip_sans or []:
        _add(ip)

    if not san_entries:
        raise ValueError("At least one SAN entry is required")

    now = dt.datetime.now(dt.timezone.utc)
    days = int(validity_days) if validity_days else 30
    if days < 1:
        raise ValueError("validity_days must be >= 1")

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=2))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
            critical=False,
        )
        .add_extension(_authority_key_id(ca_cert), critical=False)
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    leaf_pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    return leaf_pem + ca_pem, key_pem


def issue_codesign_leaf_pem(
    ca_cert_path,
    ca_key_path,
    *,
    common_name: str = "AI-SWG Lab Code Signing",
    validity_days: int = 825,
    organization: str = "AI-SWG",
    country: str = "DZ",
) -> tuple[str, str]:
    """Issue a code-signing leaf from the Pilot CA. Do not sign PEs with the CA cert itself."""
    from pathlib import Path

    ca_cert_path = Path(ca_cert_path)
    ca_key_path = Path(ca_key_path)
    with ca_cert_path.open("rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())
    with ca_key_path.open("rb") as f:
        ca_key = serialization.load_pem_private_key(f.read(), password=None)

    issuer_cn = ""
    for attr in ca_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
        issuer_cn = attr.value or ""
        break
    # Codesign leaves come from the control-plane / appliance CA only (never the
    # interception CA). Accept legacy Pilot during upgrade and exact Amastan
    # Appliance CA after rename; keep the historical lowercase prefix too.
    allowed = (
        issuer_cn == LEGACY_PILOT_CA_CN
        or issuer_cn == APPLIANCE_CA_CN
        or issuer_cn.startswith("Amastan appliance CA")
    )
    if not allowed:
        raise ValueError(
            "refuse codesign from non-appliance CA "
            f"(issuer CN={issuer_cn!r}; need {LEGACY_PILOT_CA_CN} or {APPLIANCE_CA_CN})"
        )

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cn = (common_name or "").strip() or "AI-SWG Lab Code Signing"
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, country),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
            x509.NameAttribute(NameOID.COMMON_NAME, cn[:64]),
        ]
    )
    now = dt.datetime.now(dt.timezone.utc)
    days = int(validity_days) if validity_days else 825
    if days < 1:
        raise ValueError("validity_days must be >= 1")
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=2))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=False,
                crl_sign=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CODE_SIGNING]),
            critical=True,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )
    leaf_pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    return leaf_pem, key_pem
