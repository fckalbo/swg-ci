#!/usr/bin/env python3
"""Mint a signed SWG-LIC-v2 token for E2E / lab activation (stdout: JSON).

LAB / DEV ONLY. Customer licences are minted offline by the vendor tool, never on
an appliance. This script signs with config/license/vendor_ed25519.pem and:

- never generates a keypair unless --allow-generate-lab-key is passed;
- never overwrites an existing config/license/vendor_ed25519.pub;
- honours --max-users / --pack-type / --trial / --features / --days.

With no arguments it keeps the historical lab payload (500 seats, lab features)
so existing lab callers keep working.
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
)

TOKEN_PREFIX = "SWG-LIC-v2"
REPO_ROOT = Path(__file__).resolve().parents[2]
LAB_KID = "lab"
DEFAULT_FEATURES = [
    "category_blocking",
    "shadow_it_analytics",
    "email_filtering",
    "dlp_scanning",
    "msp_fleet",
]


def _canonical_payload_bytes(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def issue_license_token(payload: dict, *, private_key_pem: str, kid: str = LAB_KID) -> str:
    key = load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    header = {"alg": "Ed25519", "typ": "SWG-LIC", "kid": kid}
    hdr_b64 = base64.urlsafe_b64encode(json.dumps(header, sort_keys=True).encode()).decode().rstrip("=")
    body = _canonical_payload_bytes(payload)
    pay_b64 = base64.urlsafe_b64encode(body).decode().rstrip("=")
    sig = key.sign(body)
    sig_b64 = base64.urlsafe_b64encode(sig).decode().rstrip("=")
    return f"{TOKEN_PREFIX}.{hdr_b64}.{pay_b64}.{sig_b64}"


def _pub_pem_for(priv_pem: str) -> str:
    private = load_pem_private_key(priv_pem.encode(), password=None)
    return private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()


def load_lab_keypair(*, allow_generate: bool) -> tuple[Path, str]:
    """Return (pub_path, priv_pem). Refuses to create keys or rewrite the trusted pubkey."""
    lic_dir = REPO_ROOT / "config" / "license"
    pub_path = lic_dir / "vendor_ed25519.pub"
    priv_path = lic_dir / "vendor_ed25519.pem"

    if priv_path.is_file():
        priv_pem = priv_path.read_text(encoding="utf-8")
        derived_pub = _pub_pem_for(priv_pem)
        if pub_path.is_file():
            if pub_path.read_text(encoding="utf-8").strip() != derived_pub.strip():
                sys.exit(
                    f"ERROR: {priv_path.name} does not match {pub_path} — refusing to "
                    "overwrite the trusted public key. Tokens signed with this pem would "
                    "not verify on this box."
                )
        elif allow_generate:
            pub_path.write_text(derived_pub, encoding="utf-8")
        else:
            sys.exit(
                f"ERROR: {pub_path} missing. Pass --allow-generate-lab-key (lab only) "
                "to write it from the lab pem."
            )
        return pub_path, priv_pem

    if not allow_generate:
        sys.exit(
            f"ERROR: {priv_path} not found. This is a lab mint tool; customer licences "
            "come from the vendor. Pass --allow-generate-lab-key (lab only) to create "
            "a new lab keypair."
        )
    if pub_path.is_file():
        sys.exit(
            f"ERROR: {pub_path} exists without its pem — refusing to replace the trusted "
            "public key with a new lab keypair."
        )
    lic_dir.mkdir(parents=True, exist_ok=True)
    private = Ed25519PrivateKey.generate()
    priv_pem = private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
    priv_path.write_text(priv_pem, encoding="utf-8")
    priv_path.chmod(0o600)
    pub_path.write_text(_pub_pem_for(priv_pem), encoding="utf-8")
    return pub_path, priv_pem


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--max-users", type=int, default=500)
    ap.add_argument("--max-endpoints", type=int, help="default: min(max-users, 50)")
    ap.add_argument("--max-tenants", type=int, default=5)
    ap.add_argument("--pack-type", default="trial")
    trial = ap.add_mutually_exclusive_group()
    trial.add_argument("--trial", dest="trial", action="store_true", default=True)
    trial.add_argument("--no-trial", dest="trial", action="store_false")
    ap.add_argument(
        "--features",
        default=",".join(DEFAULT_FEATURES),
        help="comma-separated enabled_features",
    )
    ap.add_argument("--days", type=int, default=90)
    ap.add_argument("--lic-id", default="lic-e2e-dev")
    ap.add_argument(
        "--allow-generate-lab-key",
        action="store_true",
        help="lab only: create a lab keypair / write the pubkey if missing",
    )
    args = ap.parse_args(argv)
    if args.max_users < 1:
        ap.error("--max-users must be >= 1")
    if args.days < 1:
        ap.error("--days must be >= 1")
    return args


def main(argv: list[str] | None = None) -> None:
    args = _parse_args(argv)
    pub_path, priv_pem = load_lab_keypair(allow_generate=args.allow_generate_lab_key)
    now = int(time.time())
    features = sorted({f.strip() for f in args.features.split(",") if f.strip()})
    max_endpoints = args.max_endpoints if args.max_endpoints is not None else min(args.max_users, 50)
    payload = {
        "lic_id": args.lic_id,
        "deployment_id": "dep-local",
        "customer_name": "E2E Dev",
        "tenant_id": "global",
        "issued_at": now - 3600,
        "expires_at": now + 86400 * args.days,
        "trial": args.trial,
        "pack_type": args.pack_type,
        "max_users": args.max_users,
        "max_tenants": args.max_tenants,
        "max_endpoints": max_endpoints,
        "enabled_features": features,
        "jti": f"e2e-{now}",
    }
    token = issue_license_token(payload, private_key_pem=priv_pem)
    print(
        json.dumps(
            {
                "token": token,
                "public_key_path": str(pub_path),
                "payload": payload,
            }
        )
    )


if __name__ == "__main__":
    main()
