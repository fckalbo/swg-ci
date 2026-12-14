#!/usr/bin/env python3
"""Leaf certificate helper — thin shim over certmgmt.crypto."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

try:
    from certmgmt import crypto as cert_crypto
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from certmgmt import crypto as cert_crypto  # type: ignore


def issue_leaf_pem(
    domain: str,
    ca_cert_path: Path | str,
    ca_key_path: Path | str,
    *,
    dns_sans: list[str] | None = None,
    ip_sans: list[str] | None = None,
    validity_days: int = 30,
) -> tuple[str, str]:
    return cert_crypto.issue_leaf_pem(
        domain,
        ca_cert_path,
        ca_key_path,
        dns_sans=dns_sans,
        ip_sans=ip_sans,
        validity_days=validity_days,
    )


# Back-compat for callers that instantiate CertAuthority
class CertAuthority:
    def __init__(self, cert_path: str, key_path: str):
        self.ca_cert_path = cert_path
        self.ca_key_path = key_path

    def issue_cert(
        self,
        domain: str,
        *,
        dns_sans: list[str] | None = None,
        ip_sans: list[str] | None = None,
        validity_days: int = 30,
    ) -> tuple[str, str]:
        return issue_leaf_pem(
            domain,
            self.ca_cert_path,
            self.ca_key_path,
            dns_sans=dns_sans,
            ip_sans=ip_sans,
            validity_days=validity_days,
        )


def main():
    parser = argparse.ArgumentParser(description="Generate dynamic TLS certificate for a domain")
    parser.add_argument("domain", help="Domain name for the certificate")
    args = parser.parse_args()

    domain = args.domain.strip().lower()
    if not domain:
        print("Error: Domain cannot be empty", file=sys.stderr)
        sys.exit(1)

    ca_cert_path = Path(__file__).parent.parent / "certs" / "ca.crt"
    ca_key_path = Path(__file__).parent.parent / "certs" / "ca.key"
    dynamic_dir = Path(__file__).parent.parent / "certs" / "dynamic"
    cert_file = dynamic_dir / f"{domain}.crt"
    key_file = dynamic_dir / f"{domain}.key"

    if not ca_cert_path.exists():
        print(f"Error: CA cert not found at {ca_cert_path}", file=sys.stderr)
        sys.exit(1)
    if not ca_key_path.exists():
        print(f"Error: CA key not found at {ca_key_path}", file=sys.stderr)
        sys.exit(1)

    dynamic_dir.mkdir(parents=True, exist_ok=True)
    cert_chain, private_key = issue_leaf_pem(domain, ca_cert_path, ca_key_path)
    cert_file.write_text(cert_chain)
    key_file.write_text(private_key)

    print(f"Generated certificate for {domain}")
    print(f"Certificate: {cert_file}")
    print(f"Private key: {key_file}")


if __name__ == "__main__":
    main()
