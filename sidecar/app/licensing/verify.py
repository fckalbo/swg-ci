"""Offline Ed25519 license token verification."""

from __future__ import annotations

import base64
import json
import re
import logging
import time
from functools import lru_cache
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .. import config
from .schema import LicensePayload, LicenseStatus

logger = logging.getLogger(__name__)

TOKEN_PREFIX = "SWG-LIC-v2"
# Kids that must never verify on a sealed / customer image (lab self-mint only).
LAB_KIDS = frozenset({"", "lab", "test"})


@lru_cache(maxsize=16)
def _load_vendor_public_key(path: str) -> Ed25519PublicKey:
    pem = Path(path).read_text(encoding="utf-8")
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    key = load_pem_public_key(pem.encode("utf-8"))
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("License public key must be Ed25519")
    return key


def _b64url_decode(raw: str) -> bytes:
    pad = "=" * (-len(raw) % 4)
    return base64.urlsafe_b64decode(raw + pad)


def _canonical_payload_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def parse_license_token(token: str) -> tuple[dict[str, Any], dict[str, Any], bytes]:
    """Split ``SWG-LIC-v2.<header>.<payload>.<sig>`` into parts."""
    raw = (token or "").strip()
    if not raw.startswith(TOKEN_PREFIX + "."):
        raise ValueError("Invalid license token prefix")
    parts = raw.split(".")
    if len(parts) != 4:
        raise ValueError("License token must have header, payload, and signature segments")
    _prefix, hdr_b64, pay_b64, sig_b64 = parts
    header = json.loads(_b64url_decode(hdr_b64).decode("utf-8"))
    payload = json.loads(_b64url_decode(pay_b64).decode("utf-8"))
    signature = _b64url_decode(sig_b64)
    return header, payload, signature


_KID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _public_key_path_for_kid(kid: str, default_path: str) -> str | None:
    """Resolve ``{kid}.pub`` from the keyring dir or next to the default vendor pub.

    The token header (and so ``kid``) is NOT covered by the signature: only plain key ids are
    used as file names, never paths (``../`` would let a token pick any .pub on disk).

    On sealed images there is no fallback to the default vendor pub — unknown kids are rejected.
    """
    kid_clean = (kid or "").strip()
    if kid_clean and (not _KID_RE.match(kid_clean) or ".." in kid_clean):
        if config.SWG_SEALED_IMAGE:
            return None
        return default_path
    dirs: list[Path] = []
    if config.SWG_LICENSE_KEYRING_DIR:
        dirs.append(Path(config.SWG_LICENSE_KEYRING_DIR))
    dirs.append(Path(default_path).resolve().parent)
    if kid_clean:
        for d in dirs:
            candidate = d / f"{kid_clean}.pub"
            if candidate.is_file():
                return str(candidate)
    if config.SWG_SEALED_IMAGE:
        return None
    return default_path


def verify_license_token(
    token: str,
    *,
    public_key_path: str | None = None,
    now: int | None = None,
) -> tuple[LicensePayload, LicenseStatus, str]:
    """Verify signature and temporal claims; return payload + status."""
    path = public_key_path or config.SWG_LICENSE_PUBLIC_KEY_PATH
    ts = int(now if now is not None else time.time())
    try:
        header, payload_dict, signature = parse_license_token(token)
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        return (
            LicensePayload(
                lic_id="invalid",
                deployment_id="",
                issued_at=0,
                expires_at=0,
            ),
            LicenseStatus.INVALID,
            str(exc),
        )

    alg = str(header.get("alg") or "")
    if alg not in ("Ed25519", "EdDSA"):
        return (
            LicensePayload(lic_id="invalid", deployment_id="", issued_at=0, expires_at=0),
            LicenseStatus.INVALID,
            f"Unsupported license alg: {alg}",
        )

    kid = str(header.get("kid") or "").strip()
    if config.SWG_SEALED_IMAGE and kid in LAB_KIDS:
        return (
            LicensePayload(lic_id="invalid", deployment_id="", issued_at=0, expires_at=0),
            LicenseStatus.INVALID,
            "Lab licence keys are not accepted on sealed images",
        )

    try:
        key_path = _public_key_path_for_kid(kid, str(Path(path).resolve()))
        if key_path is None:
            return (
                LicensePayload(lic_id="invalid", deployment_id="", issued_at=0, expires_at=0),
                LicenseStatus.INVALID,
                "unknown licence key",
            )
        pub = _load_vendor_public_key(key_path)
        # Signature covers the raw payload dict (unknown fields OK for older boxes).
        pub.verify(signature, _canonical_payload_bytes(payload_dict))
    except FileNotFoundError:
        logger.warning("License public key missing at %s", path)
        return (
            LicensePayload(lic_id="invalid", deployment_id="", issued_at=0, expires_at=0),
            LicenseStatus.INVALID,
            "Vendor public key not installed",
        )
    except InvalidSignature:
        return (
            LicensePayload(lic_id="invalid", deployment_id="", issued_at=0, expires_at=0),
            LicenseStatus.INVALID,
            "Signature verification failed (tampered token)",
        )
    except Exception as exc:
        return (
            LicensePayload(lic_id="invalid", deployment_id="", issued_at=0, expires_at=0),
            LicenseStatus.INVALID,
            str(exc)[:200],
        )

    try:
        payload = LicensePayload.model_validate(payload_dict)
    except Exception as exc:
        return (
            LicensePayload(lic_id="invalid", deployment_id="", issued_at=0, expires_at=0),
            LicenseStatus.INVALID,
            f"Invalid license claims: {exc}",
        )

    from .entitlements import community_standard_allowed

    std_problem = community_standard_allowed(payload)
    if std_problem:
        return payload, LicenseStatus.INVALID, std_problem

    from .revocation import revocation_reason

    revoked = revocation_reason(payload.jti, payload.lic_id)
    if revoked:
        return payload, LicenseStatus.INVALID, revoked

    if ts > payload.expires_at:
        grace = payload.grace_until
        if grace is None:
            grace = payload.expires_at + int(config.SWG_LICENSE_DEFAULT_GRACE_DAYS) * 86400
        if ts <= grace:
            return payload, LicenseStatus.GRACE, "License in grace period"
        return payload, LicenseStatus.EXPIRED, "License expired (Community limits apply)"

    return payload, LicenseStatus.ACTIVE, "License active"


def issue_license_token_for_tests(
    payload: dict[str, Any],
    *,
    private_key_pem: str,
    kid: str = "test",
) -> str:
    """Sign a license payload (unit tests / vendor CLI only)."""
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    key = load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    if not hasattr(key, "sign"):
        raise ValueError("Private key must be Ed25519")
    header = {"alg": "Ed25519", "typ": "SWG-LIC", "kid": kid}
    hdr_b64 = base64.urlsafe_b64encode(json.dumps(header, sort_keys=True).encode()).decode().rstrip("=")
    body = _canonical_payload_bytes(payload)
    pay_b64 = base64.urlsafe_b64encode(body).decode().rstrip("=")
    sig = key.sign(body)
    sig_b64 = base64.urlsafe_b64encode(sig).decode().rstrip("=")
    return f"{TOKEN_PREFIX}.{hdr_b64}.{pay_b64}.{sig_b64}"
