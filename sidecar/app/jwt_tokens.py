"""Issue JWTs for console login (RS256 with RSA keys, ES256 with EC P-256 keys). Verification stays in admin_identity."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path

import jwt

from . import config
from .jwt_support import infer_signing_algorithm_from_private_pem


@lru_cache(maxsize=1)
def _load_jwt_private_key() -> str:
    """Load PEM private key from ``JWT_PRIVATE_KEY_PATH`` (cached)."""
    key_path = Path(config.JWT_PRIVATE_KEY_PATH)
    if not key_path.is_absolute():
        key_path = Path(__file__).resolve().parents[2] / key_path
    if not key_path.exists():
        raise RuntimeError(f"JWT private key not found at {key_path}")
    return key_path.read_text()


def issue_access_token(
    *,
    sub: str,
    tenant_id: str,
    roles: list[str],
    expires_seconds: int | None = None,
    audience: str | None = None,
    second_step: bool = False,
    auth_epoch: int | None = None,
) -> str:
    """Mint RS256/ES256 access JWT for admin console login (``aud=swg-admin-api`` by default).

    ``second_step=True`` records that this token was issued only after a completed
    second-step sign-in (or that two-step was not required). Console bearer JWTs for
    accounts that need a second step are refused unless this claim is present.

    ``auth_epoch`` is the account counter sessions already use. When set, it is embedded
    so console bearer binding can refuse a token the moment the account changes — even
    in the same second as ``iat``. Omit it for classify/lab tokens and for JWTs minted
    before this field existed (those keep the ``iat`` vs ``auth_changed_at`` rule).
    """
    ttl = expires_seconds if expires_seconds is not None else config.LOGIN_ACCESS_TOKEN_TTL_SECONDS
    now = datetime.now(timezone.utc)
    payload = {
        "sub": sub,
        "tenant_id": tenant_id,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl)).timestamp()),
        "roles": roles,
        "aud": audience or config.JWT_AUDIENCE_ADMIN,
    }
    if second_step:
        payload["second_step"] = True
    if auth_epoch is not None:
        payload["auth_epoch"] = int(auth_epoch)
    if config.JWT_ISSUER:
        payload["iss"] = config.JWT_ISSUER
    pem = _load_jwt_private_key()
    algorithm = infer_signing_algorithm_from_private_pem(pem)
    token = jwt.encode(payload, pem, algorithm=algorithm)
    if isinstance(token, bytes):
        token = token.decode("utf-8")
    return token


def issue_classify_service_token(*, expires_seconds: int | None = None) -> str:
    """Mint a short-lived ``aud=swg-classify`` JWT for Envoy Wasm → sidecar."""
    ttl = expires_seconds if expires_seconds is not None else config.CLASSIFY_SERVICE_TOKEN_TTL_SECONDS
    return issue_access_token(
        sub="envoy-wasm",
        tenant_id="global",
        roles=["service"],
        expires_seconds=ttl,
        audience=config.JWT_AUDIENCE_CLASSIFY,
    )


# The Prometheus scrape token is not a console token (those are bound to a console account,
# admin_identity): its own audience, verified only for GET /metrics (metrics_scrape_auth).
# Fixed, not configurable: stack-prepare replaces a scrape token of any other audience
# (PREP_METRICS_AUD in scripts/appliance/stack-prepare/lib-stack-prepare.sh).
METRICS_AUDIENCE = "swg-metrics"
METRICS_SCRAPE_SUBJECT = "prometheus-scrape"


def issue_metrics_scrape_token(*, expires_seconds: int) -> str:
    """Mint the ``aud=swg-metrics`` JWT Prometheus presents on ``GET /metrics``."""
    return issue_access_token(
        sub=METRICS_SCRAPE_SUBJECT,
        tenant_id="global",
        roles=["service"],
        expires_seconds=expires_seconds,
        audience=METRICS_AUDIENCE,
    )


def issue_pilot_device_token(*, device_id: str, tenant_id: str, gen: int = 0) -> str:
    """Mint a 30d JWT for an enrolled pilot connector (``gen`` is the Mongo generation)."""
    ttl = config.PILOT_DEVICE_TOKEN_TTL_SECONDS
    now = datetime.now(timezone.utc)
    payload = {
        "sub": device_id,
        "device_id": device_id,
        "tenant_id": tenant_id,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl)).timestamp()),
        "aud": config.JWT_AUDIENCE_PILOT,
        "typ": "pilot_device",
        "gen": int(gen),
    }
    if config.JWT_ISSUER:
        payload["iss"] = config.JWT_ISSUER
    pem = _load_jwt_private_key()
    algorithm = infer_signing_algorithm_from_private_pem(pem)
    token = jwt.encode(payload, pem, algorithm=algorithm)
    if isinstance(token, bytes):
        token = token.decode("utf-8")
    return token
