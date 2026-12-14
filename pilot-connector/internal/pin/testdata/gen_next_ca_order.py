"""Generate next_ca_order.json with the box's own signing code (W2-PF15 / W2-PF11 contract).

Usage: python -I gen_next_ca_order.py <path to sidecar/app/pilot/software_signing.py> > next_ca_order.json

Signs with the TEST-ONLY vector key (Ed25519 seed = sha256(b"amastan-w2q-test-vector-only"),
the same as sidecar/tests/test_pilot_software_signing.py and internal/pin/pin_test.go). Never a
real key. The two CAs are throwaway self-signed certificates made here.
"""

import datetime
import hashlib
import importlib.util
import json
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID


def ca_pem(cn: str) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def main() -> None:
    spec = importlib.util.spec_from_file_location("box_software_signing", sys.argv[1])
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    key = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"amastan-w2q-test-vector-only").digest())
    live, staged = ca_pem("Fixture Live Appliance CA"), ca_pem("Fixture Staged Appliance CA")
    staged_der = x509.load_pem_x509_certificate(staged.encode()).public_bytes(serialization.Encoding.DER)
    trust = {"ca_fingerprint": "", "ca_cert_pem": live,
             "next_ca": {"ca_cert_pem": staged, "ca_sha256": hashlib.sha256(staged_der).hexdigest()}}
    signed = mod.sign_trust(trust, key.sign)
    pub = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    json.dump({"box_public_key_pem": pub.decode("ascii"), "trust": signed,
               "kinds": {"trust": mod.TRUST_KIND, "next": mod.TRUST_NEXT_KIND}}, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
