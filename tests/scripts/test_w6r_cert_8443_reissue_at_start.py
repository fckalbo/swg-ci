"""W6R-CERT round 2 (CTO ruling): a stack start re-issues the :8443 leaf once its warning can fire.

Nothing renews certs/sidecar-8443.pem while the stack runs. Its alerts warn below 30 % of the
leaf's lifetime left (never looser than the auto floor, 6.979 days) and tell the operator to
restart the appliance. Before this round prep_tls re-issued it only in its last day
(`openssl x509 -checkend 86400`) or when it did not verify against the CA, so a restart at the
warning did nothing. These tests fail there.

Fake root only, through the stack-prepare harness of test_w4_ca_interception_split_on_box (COMPOSE
stub runs tls-bootstrap on the host, prep_safe stubbed). No compose up, no lab appliance.

CI (round 3): run by the compose-validate job. Nothing here skips: without cryptography the file
does not import (an error), and a missing bash, openssl, GNU date, or a python3 that cannot import
cryptography (it runs tls-bootstrap.py) fails test_the_tools_a_stack_start_uses_are_here.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from certmgmt.crypto import APPLIANCE_CA_CN, generate_ca_pem, issue_leaf_pem  # noqa: E402
from test_w4_ca_interception_split_on_box import _run_tls_prep, _stack_harness  # noqa: E402

DATA_IP = "10.0.3.15"  # the harness's SWG_DATA_IP


def test_the_tools_a_stack_start_uses_are_here() -> None:
    """A runner without them must fail, never skip or keep a leaf by accident: prep_tls skips its
    checks without openssl, and prep_8443_renew_seconds falls back to the floor when date cannot
    read openssl's dates."""
    for tool in ("bash", "openssl", "date", "python3"):
        assert shutil.which(tool), f"{tool} is not on PATH: the :8443 re-issue at stack start cannot be tested"
    # The format `openssl x509 -startdate/-enddate` prints, read as prep_8443_renew_seconds reads it.
    r = subprocess.run(
        ["date", "-u", "-d", "Dec 20 10:00:00 2026 GMT", "+%s"], capture_output=True, text=True, timeout=10
    )
    assert r.returncode == 0 and r.stdout.strip() == "1797760800", f"date cannot read openssl's dates: {r!r}"
    r = subprocess.run(["python3", "-I", "-c", "import cryptography"], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, f"python3 (it runs tls-bootstrap.py here) cannot import cryptography: {r.stderr}"


def _write_ca(name: str = APPLIANCE_CA_CN) -> tuple[x509.Certificate, object, str, str]:
    pem, key = generate_ca_pem(common_name=name, valid_days=3650, key_size=2048)
    return x509.load_pem_x509_certificate(pem.encode()), serialization.load_pem_private_key(
        key.encode(), password=None
    ), pem, key


def _leaf_pem(ca_cert: x509.Certificate, ca_key, *, lifetime_days: float, days_left: float) -> bytes:
    """A :8443 leaf (key + certificate, as tls-bootstrap writes it) with chosen dates."""
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    not_after = now + dt.timedelta(days=days_left)
    not_before = not_after - dt.timedelta(days=lifetime_days)
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, DATA_IP)]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("swg-sidecar.local"), x509.IPAddress(ipaddress.ip_address(DATA_IP))]
            ),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return key_pem + cert.public_bytes(serialization.Encoding.PEM)


def _seed_box(tmp_path: Path, *, lifetime_days: float, days_left: float, foreign_ca: bool = False):
    """An installed appliance (CA, Envoy leaf, :8443 leaf) so prep_tls takes the upgrade path."""
    box = _stack_harness(tmp_path)
    certs = box / "opt" / "amastan" / "certs"
    ca_cert, ca_key, ca_pem, ca_key_pem = _write_ca()
    (certs / "ca.crt").write_text(ca_pem, encoding="utf-8")
    (certs / "ca.key").write_text(ca_key_pem, encoding="utf-8")
    os.chmod(certs / "ca.key", 0o600)
    leaf, leaf_key = issue_leaf_pem(
        "swg.local", certs / "ca.crt", certs / "ca.key",
        dns_sans=["swg.local"], ip_sans=[DATA_IP], validity_days=30,
    )
    (certs / "server.crt").write_text(leaf, encoding="utf-8")
    (certs / "server.key").write_text(leaf_key, encoding="utf-8")
    signer_cert, signer_key = ca_cert, ca_key
    if foreign_ca:
        signer_cert, signer_key, _p, _k = _write_ca(name="Some Other CA")
    pem_8443 = certs / "sidecar-8443.pem"
    pem_8443.write_bytes(_leaf_pem(signer_cert, signer_key, lifetime_days=lifetime_days, days_left=days_left))
    os.chmod(pem_8443, 0o644)
    return box, certs, ca_cert, pem_8443


def _cert_of(pem_8443: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(pem_8443.read_bytes())  # skips the key block


def _prep(box: Path) -> str:
    r = _run_tls_prep(box)
    out = r.stdout + "\n" + r.stderr
    assert r.returncode == 0, out
    return out


def _assert_reissued(certs: Path, ca_cert: x509.Certificate, pem_8443: Path, before: bytes, inode: int, out: str):
    assert pem_8443.read_bytes() != before, f"the :8443 leaf was kept; prep output:\n{out}"
    leaf = _cert_of(pem_8443)
    leaf.verify_directly_issued_by(ca_cert)  # the same CA: enrolled PCs keep trusting it
    assert (certs / "ca.crt").read_bytes() == ca_cert.public_bytes(serialization.Encoding.PEM)
    left = (leaf.not_valid_after_utc - dt.datetime.now(dt.timezone.utc)).total_seconds() / 86400
    assert left > 364, f"re-issued leaf has {left:.2f} days left, expected a fresh 365-day leaf"
    sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert DATA_IP in [str(ip) for ip in sans.get_values_for_type(x509.IPAddress)]
    assert pem_8443.stat().st_ino == inode, "re-issued as a new file: HAProxy's file mount keeps the old one"


@pytest.mark.parametrize(
    ("lifetime_days", "days_left"),
    [
        (365, 100),  # 27 % left: the warning (< 109.5 d) fires
        (30, 8.5),  # the lab copy of the 30-day inspection leaf: 28 % left (< 9 d)
        (10, 6.5),  # a short leaf under the auto floor (< 6.979 d): the warning fires at 65 % left
    ],
    ids=["365d-27pct", "30d-28pct", "10d-under-floor"],
)
def test_stack_start_reissues_the_8443_leaf_once_its_warning_can_fire(
    tmp_path: Path, lifetime_days: float, days_left: float
) -> None:
    box, certs, ca_cert, pem_8443 = _seed_box(tmp_path, lifetime_days=lifetime_days, days_left=days_left)
    before, inode = pem_8443.read_bytes(), pem_8443.stat().st_ino
    out = _prep(box)
    _assert_reissued(certs, ca_cert, pem_8443, before, inode, out)


@pytest.mark.parametrize(
    ("lifetime_days", "days_left"),
    [
        (365, 120),  # 33 % left
        (30, 10),  # 33 % left, above the 6.979-day floor
    ],
    ids=["365d-33pct", "30d-33pct"],
)
def test_stack_start_keeps_an_8443_leaf_with_more_than_30_percent_left(
    tmp_path: Path, lifetime_days: float, days_left: float
) -> None:
    box, _certs, _ca, pem_8443 = _seed_box(tmp_path, lifetime_days=lifetime_days, days_left=days_left)
    before = pem_8443.read_bytes()
    out = _prep(box)
    assert pem_8443.read_bytes() == before, f"a leaf with more than 30 % left was re-issued:\n{out}"
    assert "created certs/sidecar-8443.pem" not in out


def test_stack_start_still_reissues_a_leaf_the_ca_does_not_sign(tmp_path: Path) -> None:
    """W2-PF11 kept: a long-lived leaf that does not verify against the live CA is re-issued."""
    box, certs, ca_cert, pem_8443 = _seed_box(tmp_path, lifetime_days=365, days_left=300, foreign_ca=True)
    before, inode = pem_8443.read_bytes(), pem_8443.stat().st_ino
    out = _prep(box)
    _assert_reissued(certs, ca_cert, pem_8443, before, inode, out)
