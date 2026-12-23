"""Who may read ``GET /metrics``: the appliance's own scrape token, or a console operator.

A console JWT (``aud=swg-admin-api``) is bound to a console account: the account must exist,
be enabled and unchanged since the token was issued (``admin_identity``). Prometheus is not a
console account, so its token is not a console token. It has its own audience
(``jwt_tokens.METRICS_AUDIENCE``) and one job, this route:

* it is verified here and nowhere else, so every other route refuses it (the admin routes
  verify ``aud=swg-admin-api``, the filter routes ``aud=swg-classify``, the device routes
  their own);
* it carries no console role, and the identity returned here has none.

There is no setting that relaxes the account check: a console token on ``/metrics`` goes
through ``get_admin_identity`` like on any admin route.

W9-2: a customer ``metrics_read`` token (``amst_…``) is refused here too; its only route is the
``/federate`` check (``metrics_export.federate_check``). Test:
``test_w9_2_metrics_token.py::test_customer_token_refused_on_metrics_scrape``.
"""

from __future__ import annotations

import asyncio
import logging

import jwt
from fastapi import HTTPException, Request, status

from .admin_identity import get_admin_identity
from .auth import Identity, _decode_local_service_token, _jwt_from_authorization_header
from .jwt_tokens import METRICS_AUDIENCE, METRICS_SCRAPE_SUBJECT

logger = logging.getLogger(__name__)

_VERIFY_TIMEOUT_SECONDS = 8.0


def _unverified_audience(token: str) -> object:
    """The ``aud`` a token claims. Only picks the verifier below; nothing is trusted from it."""
    try:
        return jwt.decode(token, options={"verify_signature": False}).get("aud")
    except Exception:
        return None


async def require_metrics_reader(request: Request) -> Identity:
    """FastAPI dependency of ``GET /metrics`` when ``METRICS_REQUIRE_AUTH`` is on.

    Raises:
        HTTPException: 401 for a scrape token that does not verify (signature, issuer, expiry,
            audience), 403 for another subject, 503 when verification times out; otherwise
            whatever ``get_admin_identity`` raises for a console credential.
    """
    token = _jwt_from_authorization_header(request)
    if not token or _unverified_audience(token) != METRICS_AUDIENCE:
        return await get_admin_identity(request)
    try:
        claims = await asyncio.wait_for(
            asyncio.to_thread(_decode_local_service_token, token, expected_audience=METRICS_AUDIENCE),
            timeout=_VERIFY_TIMEOUT_SECONDS,
        )
    except asyncio.TimeoutError as exc:
        logger.warning("Metrics scrape token verification timed out")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Metrics token verification timed out",
        ) from exc
    except Exception as exc:
        logger.debug("Metrics scrape token rejected", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid metrics token",
            headers={"WWW-Authenticate": 'Bearer realm="SWG Metrics"'},
        ) from exc
    if str(claims.get("sub") or "") != METRICS_SCRAPE_SUBJECT:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Metrics scrape identity required",
        )
    # No console role and never cached as request.state.admin_identity: this is not an operator.
    return Identity(tenant_id="global", user_id=METRICS_SCRAPE_SUBJECT, claims=dict(claims), roles=[])
