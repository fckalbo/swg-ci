"""D14: AI-only suspicion → warning page with "Continue" (doc 24, founder decision 2026-11-03).

Lists, threat feeds and overrides still block. When only the AI flags a site, the sidecar answers
``verdict=warn``; "Continue anyway" posts to ``{APPEAL_BASE_URL}/appeal`` (the vhost Wasm passes
straight to the sidecar) with ``action=proceed`` and a signed token bound to tenant + user (+ client
IP for anonymous users) + URL + CSRF. The sidecar then remembers this user's choice for this host for
``WARN_PROCEED_TTL_SECONDS``; the next classify for that user + host is allowed (``warning_accepted``)
after the list checks and before the shared score cache and the AI.

Warn and warning-accepted answers carry ``cacheable: false``: they are per user, so neither the Wasm
L2 cache nor the classify coalescer may hand them to someone else. The warning HTML (which embeds the
user's token) is attached per request after coalescing — see ``attach_warn_page``.
"""

from __future__ import annotations

import html
import logging
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import jwt

from . import config, database
from .auth import get_tenant_key

logger = logging.getLogger(__name__)

TOKEN_TYPE = "proceed"
ACCEPTED_REASON = "warning_accepted"


def _host(url: str) -> str:
    parsed = urlparse(url if "://" in url else f"http://{url}")
    return (parsed.hostname or "").lower().strip(".")


def _who(user_id: str, client_ip: str | None) -> str:
    """Anonymous users are told apart by client IP so one person's choice is not everyone's."""
    user = (user_id or "anonymous").strip() or "anonymous"
    if user == "anonymous":
        return f"anonymous@{(client_ip or '').strip() or 'unknown'}"
    return user


def proceed_key(tenant_id: str, user_id: str, url: str, client_ip: str | None = None) -> str:
    return get_tenant_key(
        f"warn_proceed:{_who(user_id, client_ip)}:{_host(url)}", tenant_id=(tenant_id or "global").strip() or "global"
    )


def proceed_identity(identity, jwt_raw: str | None, client_ip: str | None) -> tuple[str, str, str]:
    """``(tenant_id, user_id, client_ip)`` — same resolution as block-page appeal tokens."""
    from . import classifier_io

    tenant_id, user_id = classifier_io._appeal_identity_for_block(identity, jwt_raw)
    return tenant_id, user_id, (client_ip or "").strip()


def issue_proceed_token(*, tenant_id: str, user_id: str, client_ip: str, url: str, csrf_token: str) -> str:
    from .jwt_support import infer_signing_algorithm_from_private_pem
    from .jwt_tokens import _load_jwt_private_key

    now = datetime.now(timezone.utc)
    payload = {
        "sub": (user_id or "anonymous").strip() or "anonymous",
        "tenant_id": (tenant_id or "global").strip() or "global",
        "ip": (client_ip or "").strip(),
        "url": (url or "").strip(),
        "csrf": (csrf_token or "").strip(),
        "typ": TOKEN_TYPE,
        "aud": config.JWT_AUDIENCE_APPEAL,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=config.APPEAL_TOKEN_TTL_SECONDS)).timestamp()),
    }
    if config.JWT_ISSUER:
        payload["iss"] = config.JWT_ISSUER
    pem = _load_jwt_private_key()
    token = jwt.encode(payload, pem, algorithm=infer_signing_algorithm_from_private_pem(pem))
    return token.decode("utf-8") if isinstance(token, bytes) else token


def verify_proceed_token(token: str, *, csrf_token: str, url: str, public_key_pem: str) -> tuple[str, str, str]:
    """Return ``(tenant_id, user_id, client_ip)``; ValueError on any mismatch (type, URL, CSRF, expiry, signature)."""
    from .jwt_support import decode_local_service_jwt

    raw = (token or "").strip()
    if not raw:
        raise ValueError("proceed_token required")
    claims = decode_local_service_jwt(
        raw, public_key_pem=public_key_pem, audience=config.JWT_AUDIENCE_APPEAL, issuer=config.JWT_ISSUER or None
    )
    if str(claims.get("typ") or "") != TOKEN_TYPE:
        raise ValueError("invalid proceed token type")
    if not url or str(claims.get("url") or "").strip() != url.strip():
        raise ValueError("proceed url mismatch")
    bound, given = str(claims.get("csrf") or "").strip(), (csrf_token or "").strip()
    if not bound or not given or bound != given:
        raise ValueError("csrf mismatch")
    return (
        str(claims.get("tenant_id") or "global").strip() or "global",
        str(claims.get("sub") or "anonymous").strip() or "anonymous",
        str(claims.get("ip") or "").strip(),
    )


async def record_proceed(*, tenant_id: str, user_id: str, url: str, client_ip: str | None = None) -> None:
    await database.redis_client.set(
        proceed_key(tenant_id, user_id, url, client_ip), "1", ex=int(config.WARN_PROCEED_TTL_SECONDS)
    )


async def has_proceed(*, tenant_id: str, user_id: str, url: str, client_ip: str | None = None) -> bool:
    if config.AI_ONLY_ACTION != "warn" or database.redis_client is None or not _host(url):
        return False
    try:
        return bool(await database.redis_client.exists(proceed_key(tenant_id, user_id, url, client_ip)))
    except Exception:
        logger.warning("warn-proceed lookup failed; showing the warning again", exc_info=True)
        return False


def accepted_response() -> dict:
    return {"verdict": "allow", "score": 0.0, "reason": ACCEPTED_REASON, "cacheable": False}


def safe_redirect_target(url: str) -> str | None:
    """Only http(s) URLs with a host — never javascript:, data: or a relative path."""
    parsed = urlparse((url or "").strip())
    if parsed.scheme in ("http", "https") and parsed.hostname:
        return parsed.geturl()
    return None


def build_warn_page_html(url: str, tenant_id: str, user_id: str, client_ip: str) -> str:
    from .appeal_tokens import generate_csrf_token

    esc = lambda s: html.escape(s or "", quote=True)  # noqa: E731
    base = (config.APPEAL_BASE_URL or "").strip().rstrip("/")
    action = f"{base}/appeal" if base else "/appeal"
    csrf = generate_csrf_token()
    token = issue_proceed_token(tenant_id=tenant_id, user_id=user_id, client_ip=client_ip, url=url, csrf_token=csrf)
    host = _host(url) or url
    # Referrer policy "origin": see block_page.build_block_page_html (W2-PF9); without it the form post
    # from an inspected HTTPS page carries Origin: null and "Continue anyway" is refused.
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/>
<meta name="referrer" content="origin"/>
<title>Warning — this site may be unsafe</title>
<style>body{{font-family:system-ui,sans-serif;max-width:38rem;margin:3rem auto;padding:0 1rem;color:#1f2328}}
h1{{font-size:1.4rem;color:#9a6700}}.host{{font-weight:600;word-break:break-all}}
.actions{{display:flex;gap:.75rem;margin-top:1.5rem;flex-wrap:wrap}}
button{{font-size:1rem;padding:.6rem 1.1rem;border-radius:6px;border:1px solid #d0d7de;cursor:pointer}}
.back{{background:#1f6feb;color:#fff;border-color:#1f6feb}}.note{{color:#57606a;font-size:.9rem;margin-top:1.5rem}}</style></head>
<body><h1>Warning: this site may be unsafe</h1>
<p>Amastan's AI check thinks <span class="host">{esc(host)}</span> may be a phishing site. It is not on a block list.</p>
<p>If you were not expecting this site, go back. If you know it and trust it, you can continue — your choice is recorded.</p>
<div class="actions">
<button class="back" type="button" onclick="history.back()">Go back (recommended)</button>
<form method="post" action="{esc(action)}">
<input type="hidden" name="action" value="proceed"/>
<input type="hidden" name="url" value="{esc(url)}"/>
<input type="hidden" name="proceed_token" value="{esc(token)}"/>
<input type="hidden" name="csrf_token" value="{esc(csrf)}"/>
<button type="submit">Continue anyway</button></form></div>
<p class="note">Amastan AI Secure Web Gateway · AI warning (not a block list) · your administrator can see this choice.</p>
</body></html>"""


def ai_only_verdict(payload: dict, *, url: str, identity, jwt_raw: str | None) -> dict:
    """Turn an AI-only block into a warning (D14) — or keep the block when ``AI_ONLY_ACTION=block``.

    The warning carries no HTML here: it may be shared by the coalescer, so the per-user page is
    attached later by ``attach_warn_page``.
    """
    from . import classifier_io

    if config.AI_ONLY_ACTION != "warn":
        return classifier_io._block_payload(payload, url=url, identity=identity, jwt_raw=jwt_raw)
    out = dict(payload)
    out["verdict"] = "warn"
    out.setdefault("reason", "ai_suspicion")
    out["cacheable"] = False
    out.pop("block_html", None)
    return out


def attach_warn_page(body: dict, *, url: str, identity, jwt_raw: str | None, client_ip: str | None) -> dict:
    """Return a copy of a ``warn`` body with this user's warning page; other bodies unchanged."""
    if str(body.get("verdict") or "").lower() != "warn":
        return body
    tenant_id, user_id, ip = proceed_identity(identity, jwt_raw, client_ip)
    out = dict(body)
    out["block_html"] = build_warn_page_html(url, tenant_id, user_id, ip)
    return out
