"""Infer JWT signing algorithm from PEM material; decode local service tokens (RS256 / ES256)."""

from __future__ import annotations

from typing import Any, Literal

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

_LOCAL_ALGS: tuple[str, ...] = ("RS256", "ES256")


def infer_signing_algorithm_from_private_pem(pem: str) -> Literal["RS256", "ES256"]:
    """Return PyJWT algorithm name for a PEM-encoded private key (RSA or EC P-256)."""
    key = serialization.load_pem_private_key(
        pem.encode("utf-8"),
        password=None,
    )
    if isinstance(key, rsa.RSAPrivateKey):
        return "RS256"
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return "ES256"
    raise ValueError(f"Unsupported private key type for JWT signing: {type(key).__name__}")


def decode_local_service_jwt(
    token: str,
    *,
    public_key_pem: str,
    options: dict[str, Any] | None = None,
    audience: str | None = None,
    issuer: str | None = None,
) -> dict[str, Any]:
    """Verify signature and claims using algorithm from the JWT header (RS256 or ES256 only)."""
    header = jwt.get_unverified_header(token)
    alg = header.get("alg")
    if alg not in _LOCAL_ALGS:
        raise ValueError(f"Unsupported local JWT algorithm: {alg!r}")
    opts = options if options is not None else {"verify_exp": True, "verify_signature": True}
    decode_kwargs: dict[str, Any] = {
        "algorithms": [alg],
        "options": opts,
    }
    if audience:
        decode_kwargs["audience"] = audience
    if issuer:
        decode_kwargs["issuer"] = issuer
    return jwt.decode(token, key=public_key_pem, **decode_kwargs)
