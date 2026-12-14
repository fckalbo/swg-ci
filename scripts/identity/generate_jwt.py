#!/usr/bin/env python3
"""Generate a signed JWT for local demos, scripts, and test tooling.

This script reads a PEM private key (RSA or EC) and emits a compact JWT string.
It is used by other helper scripts in `scripts/` to authenticate against sidecar
and admin APIs during demos and smoke checks.
"""
import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa


def _infer_algorithm_from_private_pem(pem: str) -> str:
    key = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    if isinstance(key, rsa.RSAPrivateKey):
        return "RS256"
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return "ES256"
    raise SystemExit(f"Unsupported private key type for JWT: {type(key).__name__}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a JWT signed with RS256 (RSA) or ES256 (EC P-256).")
    parser.add_argument("--sub", required=True, help="Subject (user id) claim")
    parser.add_argument("--tenant_id", required=True, help="Tenant ID claim")
    parser.add_argument(
        "--roles",
        default="",
        help="Comma-separated roles claim (e.g. admin,auditor or policy_editor,superadmin)",
    )
    parser.add_argument(
        "--private_key_path",
        default="config/jwt/private.pem",
        help="Path to PEM private key (RSA or EC prime256v1)",
    )
    parser.add_argument(
        "--exp_minutes",
        type=int,
        default=60,
        help="Token lifetime in minutes from now (default: 60). Use a negative value for an already-expired token (testing only).",
    )
    parser.add_argument(
        "--audience",
        default="swg-admin-api",
        help="JWT aud claim (swg-admin-api for admin/BFF, swg-classify for POST /classify)",
    )
    parser.add_argument(
        "--issuer",
        default="swg-sidecar",
        help="JWT iss claim (default: swg-sidecar)",
    )
    args = parser.parse_args()

    private_key_path = Path(args.private_key_path)
    if not private_key_path.exists():
        raise SystemExit(f"Private key not found: {private_key_path}")

    private_key = private_key_path.read_text()
    algorithm = _infer_algorithm_from_private_pem(private_key)
    now = datetime.now(timezone.utc)
    roles_raw = [x.strip() for x in (args.roles or "").split(",") if x.strip()]
    iat = int(now.timestamp())
    exp_dt = now + timedelta(minutes=args.exp_minutes)
    payload = {
        "sub": args.sub,
        "tenant_id": args.tenant_id,
        "iat": iat,
        "exp": int(exp_dt.timestamp()),
        "aud": (args.audience or "swg-admin-api").strip(),
        "iss": (args.issuer or "swg-sidecar").strip(),
    }
    if roles_raw:
        payload["roles"] = roles_raw

    token = jwt.encode(payload, private_key, algorithm=algorithm)
    if isinstance(token, bytes):
        token = token.decode("utf-8")

    decoded = jwt.decode(token, options={"verify_signature": False})
    print(json.dumps(decoded, indent=2), file=sys.stderr)
    print(token)


if __name__ == "__main__":
    main()
