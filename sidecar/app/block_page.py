"""End-user block page and license-fault page, and the appeal identity they embed.

Moved verbatim from ``classifier_io`` (W2-C) so the block page has one owner (W2-P); ``classifier_io``
re-exports every name, so existing callers and the ``classifier`` facade are unchanged.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextvars
import html
import logging
import time
import uuid
from urllib.parse import urlsplit, urlunsplit

from .appeal_tokens import canonical_appeal_url, generate_csrf_token, issue_appeal_token
from .auth import Identity
from .block_page_boot import (
    BLOCK_PAGE_BOOT_SCRIPT,
    BLOCK_PAGE_SCRIPT_CSP,
    BLOCK_PAGE_STYLES,
    BLOCK_PAGE_STYLE_CSP,
)
from .block_page_i18n import (
    BLOCK_PAGE_STRINGS,
    DEFAULT_BLOCK_CONTACT,
    clean_accept_language,
    infer_decided_by,
    pick_locale,
    reason_text,
)
from . import config

logger = logging.getLogger(__name__)

_BLOCK_CONTACT_FIELD = "block_contact"
_RBI_AVAIL_CACHE: dict[str, float | bool | None] = {"at": 0.0, "ok": None}
_RBI_CACHE_TTL_SECONDS = 15.0
_RBI_PROBE_TIMEOUT_SECONDS = 0.25


def _rbi_cache_fresh() -> bool:
    at = float(_RBI_AVAIL_CACHE.get("at") or 0.0)
    return time.monotonic() - at < _RBI_CACHE_TTL_SECONDS and _RBI_AVAIL_CACHE.get("ok") is not None


def set_rbi_availability_cache(ok: bool) -> None:
    """Test hook and async refresh target for RBI availability at block-page render time."""
    _RBI_AVAIL_CACHE["at"] = time.monotonic()
    _RBI_AVAIL_CACHE["ok"] = bool(ok)


def _rbi_hop_configured() -> bool:
    from .rbi.engine import hop_client

    return hop_client() is not None


def decide_rbi_offer(base: dict) -> bool:
    """Single RBI button decision (F-058): pack, capacity, reason, known availability only."""
    pack = (getattr(config, "SWG_PACK_TYPE", "") or "").strip().lower()
    if pack in ("community_lite", "lite"):
        return False
    if int(getattr(config, "RBI_MAX_SESSIONS", 0) or 0) < 1:
        return False
    reason = str(base.get("reason") or "").lower()
    if any(tok in reason for tok in ("port not allowed", "connect", "license", "plane_isolation")):
        return False
    explicit = base.get("rbi_available")
    if explicit is False:
        return False
    if not _rbi_hop_configured():
        return False
    if _rbi_cache_fresh():
        return bool(_RBI_AVAIL_CACHE["ok"])
    return False


async def ensure_rbi_availability_cached() -> None:
    """Refresh RBI availability for block pages (15 s TTL, short probe timeout)."""
    if _rbi_cache_fresh():
        return
    from .classifier_io import is_rbi_available

    try:
        ok = await asyncio.wait_for(is_rbi_available(), timeout=_RBI_PROBE_TIMEOUT_SECONDS)
        set_rbi_availability_cache(bool(ok))
    except Exception:
        _RBI_AVAIL_CACHE["at"] = time.monotonic()
        _RBI_AVAIL_CACHE["ok"] = False


def _refresh_rbi_availability_cache_sync() -> None:
    if _rbi_cache_fresh():
        return

    async def _probe() -> bool | None:
        from .classifier_io import is_rbi_available

        try:
            return await asyncio.wait_for(is_rbi_available(), timeout=_RBI_PROBE_TIMEOUT_SECONDS)
        except Exception:
            return None

    def _run_probe() -> bool | None:
        return asyncio.run(_probe())

    ok: bool | None = None
    try:
        asyncio.get_running_loop()
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            fut = pool.submit(_run_probe)
            ok = fut.result(timeout=_RBI_PROBE_TIMEOUT_SECONDS + 0.15)
    except RuntimeError:
        ok = _run_probe()
    except Exception:
        ok = None
    if ok is None:
        _RBI_AVAIL_CACHE["at"] = time.monotonic()
        _RBI_AVAIL_CACHE["ok"] = False
    else:
        set_rbi_availability_cache(bool(ok))


def _strip_query_for_display(url: str) -> str:
    try:
        p = urlsplit(url)
        path = p.path or "/"
        return urlunsplit((p.scheme, p.netloc, path, "", ""))
    except Exception:
        return url.split("?", 1)[0]


#: The ``Accept-Language`` of the request being answered (W2-PF4). Set by the classify route and by
#: ``POST /block-page`` before anything builds a page; each request runs in its own task, so one
#: request's language never reaches another's page (a coalesced waiter rebuilds its page in its own task).
_REQUEST_LANGUAGE: contextvars.ContextVar[str] = contextvars.ContextVar("block_page_accept_language", default="")


def set_request_language(accept_language: object) -> None:
    """Remember this request's ``Accept-Language`` for the block page built while answering it."""
    _REQUEST_LANGUAGE.set(clean_accept_language(accept_language))


def _page_locale(lang: str | None) -> str:
    if lang and lang in BLOCK_PAGE_STRINGS:
        return lang
    return pick_locale(lang if lang else _REQUEST_LANGUAGE.get())


def build_block_page_html(
    url: str,
    tenant_id: str,
    user_id: str,
    jwt_token: str,
    *,
    decided_by: str | None = None,
    request_id: str | None = None,
    contact: str | None = None,
    show_rbi: bool | None = None,
    display_url: str | None = None,
    lang: str | None = None,
) -> str:
    """Self-service appeal form HTML (inline CSS), in one language (F-015, W2-PF4).

    ``lang``: a console locale code, or an ``Accept-Language`` value; by default the language of the
    request being answered (``set_request_language``), else English. Every call mints a new appeal token.
    """
    esc = lambda s: html.escape(s or "", quote=True)
    esc_body = lambda s: html.escape(s or "", quote=False)
    locale = _page_locale(lang)
    copy = BLOCK_PAGE_STRINGS[locale]
    db = decided_by or "default_block"
    ref = (request_id or "").strip() or str(uuid.uuid4())
    contact_line = (contact or "").strip() or DEFAULT_BLOCK_CONTACT
    if contact_line == DEFAULT_BLOCK_CONTACT:
        contact_line = copy["contact_default"]
    host_label = esc_body(_strip_query_for_display(display_url or url))
    appeal_url = canonical_appeal_url(url)
    from .rbi_service import appeal_uses_plain_http_fallback, public_appeal_base_url

    # Both forms post to the data TLS listener when it exists, else to the plain appeal base (F-167).
    form_base = public_appeal_base_url(for_form=True)
    action = f"{form_base}/appeal" if form_base else "/appeal"
    rbi_endpoint = f"{form_base}/appeal/rbi/sessions" if form_base else "/appeal/rbi/sessions"
    offer_rbi = bool(show_rbi)
    form_action_csp = "'self'"
    if form_base:
        form_action_csp += f" {action}" + (f" {rbi_endpoint}" if offer_rbi else "")
    plain_http = appeal_uses_plain_http_fallback()
    csp = (
        f"default-src 'none'; style-src {BLOCK_PAGE_STYLE_CSP}; script-src {BLOCK_PAGE_SCRIPT_CSP}; "
        f"form-action {form_action_csp}; base-uri 'none'; frame-ancestors 'none'"
    )
    csrf_token = generate_csrf_token()
    appeal_token = issue_appeal_token(
        tenant_id=tenant_id,
        user_id=user_id,
        url=url,
        csrf_token=csrf_token,
    )
    rbi_block = ""
    if offer_rbi:
        # W3-R1 r4 ruling c (F-165): a top-level form post, answered 303 to the Preparing page on the
        # same origin as this action. No script call, so no CORS and no connect-src.
        rbi_block = f"""
    <form method="post" action="{esc(rbi_endpoint)}" class="divider" id="rbi-section">
      <input type="hidden" name="url" value="{esc(appeal_url)}"/>
      <input type="hidden" name="appeal_token" value="{esc(appeal_token)}"/>
      <input type="hidden" name="csrf_token" value="{esc(csrf_token)}"/>
      <input type="hidden" name="lang" value="{esc(copy['lang'])}"/>
      <button type="submit" class="secondary" id="rbi-open">{esc_body(copy['rbi_button'])}</button>
      <p class="hint" id="bp-rbi-hint">{esc_body(copy['rbi_hint'])}</p>
    </form>"""
    root_data = (
        f'data-decided-by="{esc(db)}" data-copy-ref="{esc(copy["copy_ref"])}" data-copied="{esc(copy["copied"])}"'
    )
    # W6F LABA-06: a block because the site check could not run says so, not "blocked by policy".
    check_unavailable = db == "degraded"
    page_title = copy["unavailable_title"] if check_unavailable else copy["title"]
    headline_copy = copy["headline_unavailable"] if check_unavailable else copy["headline"]
    headline = esc_body(headline_copy).replace("{host}", f"<bdi>{host_label}</bdi>")
    contact_text = esc_body(copy["contact_line"]).replace("{contact}", esc_body(contact_line))
    http_note = ""
    if plain_http:
        note = copy.get("appeal_http_fallback") or (
            "This appeal form uses an unencrypted HTTP connection (HTTPS fallback is not available)."
        )
        http_note = f'<p class="hint" id="bp-http-fallback">{esc_body(note)}</p>'
    # Style and script sit between their tags with nothing around them: the CSP hashes are of those bytes.
    # Referrer policy "origin" (W2-PF9): on an inspected HTTPS site the form posts to the appliance's
    # http:// address. Under the browser default (strict-origin-when-cross-origin) that request carries
    # no Referer and Origin: null, which POST /appeal refuses. "origin" sends the blocked site's origin
    # (scheme, host, port; never the path) and nothing more: the form's own url field already names the
    # whole blocked URL, and the page's CSP lets it reach nothing but the appliance.
    return f"""<!DOCTYPE html>
<html lang="{esc(copy['lang'])}" dir="{esc(copy['dir'])}">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <meta http-equiv="Content-Security-Policy" content="{esc(csp)}"/>
  <meta name="referrer" content="origin"/>
  <title>{esc_body(page_title)}</title>
  <style>{BLOCK_PAGE_STYLES}</style>
</head>
<body>
  <div class="card" id="bp-root" {root_data}>
    <div class="badge">Amastan</div>
    <h1 id="bp-headline">{headline}</h1>
    <p class="meta" id="bp-why"><strong id="bp-why-label">{esc_body(copy['reason_heading'])}</strong>:
      <span id="bp-reason-text">{esc_body(reason_text(db, locale))}</span></p>
    <p class="meta"><strong id="bp-ref-label">{esc_body(copy['reference_heading'])}</strong>:
      <span class="ref-row"><code class="ref" id="bp-ref">{esc_body(ref)}</code>
      <button type="button" class="copy" id="bp-copy">{esc_body(copy['copy_ref'])}</button></span></p>
    <p class="meta" id="bp-contact">{contact_text}</p>
    <form method="post" action="{esc(action)}">
      <input type="hidden" name="url" value="{esc(appeal_url)}"/>
      <input type="hidden" name="appeal_token" value="{esc(appeal_token)}"/>
      <input type="hidden" name="csrf_token" value="{esc(csrf_token)}"/>
      <input type="hidden" name="lang" value="{esc(copy['lang'])}"/>
      <label for="reason" id="bp-reason-label">{esc_body(copy['reason_label'])}</label>
      <textarea id="reason" name="reason" maxlength="4000" placeholder="{esc(copy['reason_placeholder'])}"></textarea>
      <button type="submit" id="bp-submit">{esc_body(copy['submit'])}</button>
      <p class="hint" id="bp-hint">{esc_body(copy['hint'])}</p>
      {http_note}
    </form>
    {rbi_block}
  </div>
  <script>{BLOCK_PAGE_BOOT_SCRIPT}</script>
</body>
</html>"""


def build_license_fault_page_html(
    *,
    code: str,
    message: str = "",
    required_feature: str | None = None,
    gateway_id: str | None = None,
) -> str:
    """HTML for appliance license faults (no appeal form — contact IT/admin)."""
    esc_body = lambda s: html.escape(s or "", quote=False)
    status_label = esc_body((code or "LICENSE_REQUIRED").replace("_", " ").title())
    msg = esc_body(message or "No active license on this security gateway.")
    feature_line = ""
    if required_feature:
        feature_line = (
            f'<p class="detail">Required entitlement: <code>{esc_body(required_feature)}</code></p>'
        )
    network_line = ""
    if gateway_id:
        network_line = f'<p class="detail">Appliance: <code>{esc_body(gateway_id)}</code></p>'
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>Security gateway unavailable</title>
  <style>
    body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 0; padding: 2rem;
      background: #1c1917; color: #fef3c7; line-height: 1.5; }}
    .card {{ max-width: 40rem; margin: 0 auto; background: #292524; border: 1px solid #b45309; border-radius: 12px;
      padding: 1.5rem 1.75rem; box-shadow: 0 10px 40px rgba(0,0,0,.35); }}
    h1 {{ font-size: 1.15rem; margin: 0 0 0.75rem; font-weight: 600; color: #fde68a; }}
    p {{ margin: 0.5rem 0; color: #fcd34d; }}
    .detail {{ font-size: 0.9rem; color: #fbbf24; }}
    code {{ font-family: ui-monospace, monospace; font-size: 0.85em; }}
    .hint {{ font-size: 0.85rem; color: #d97706; margin-top: 1rem; padding-top: 0.75rem; border-top: 1px solid #78350f; }}
    ul {{ margin: 0.75rem 0 0 1.1rem; padding: 0; color: #fbbf24; font-size: 0.9rem; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Administrative service warning — license required</h1>
    <p><strong>Status:</strong> {status_label}</p>
    <p class="detail">{msg}</p>
    {feature_line}
    {network_line}
    <p class="detail">The security gateway is undergoing administrative licensing maintenance.
      This is <strong>not</strong> a web security policy block.</p>
    <ul>
      <li>Do not report this to the cyber security desk as a site block.</li>
      <li>Contact your IT administrator to activate a valid license (Settings → Billing).</li>
    </ul>
    <p class="hint">Web filtering is not in effect until licensing is restored.</p>
  </div>
</body>
</html>"""


_ENVOY_WASM_SERVICE_SUB = "envoy-wasm"


def _strip_bearer_jwt(raw: str | None) -> str:
    t = (raw or "").strip()
    if t.lower().startswith("bearer "):
        return t[7:].strip()
    return t


def _appeal_identity_for_block(identity: Identity, jwt_raw: str | None) -> tuple[str, str]:
    """Resolve tenant/user for appeal tokens when Wasm calls classify as envoy-wasm."""
    tenant_id = (identity.tenant_id or "global").strip() or "global"
    user_id = (identity.user_id or "anonymous").strip() or "anonymous"
    if user_id != _ENVOY_WASM_SERVICE_SUB:
        return tenant_id, user_id
    token = _strip_bearer_jwt(jwt_raw)
    if not token:
        return tenant_id, "anonymous"
    try:
        from .auth import verify_token_with_fallback

        end_user = verify_token_with_fallback(
            token,
            default_tenant=tenant_id,
            expected_audience=config.JWT_AUDIENCE_CLASSIFY,
        )
        eu_tenant = (end_user.tenant_id or tenant_id).strip() or tenant_id
        eu_user = (end_user.user_id or "anonymous").strip() or "anonymous"
        if eu_user != _ENVOY_WASM_SERVICE_SUB:
            return eu_tenant, eu_user
    except Exception:
        logger.debug("Could not decode end-user jwt for block appeal token", exc_info=True)
    return tenant_id, "anonymous"


async def _load_block_contact(tenant_id: str) -> str:
    from . import database
    from .auth import get_tenant_key

    tid = (tenant_id or "global").strip() or "global"
    if database.redis_client is None:
        return DEFAULT_BLOCK_CONTACT
    key = get_tenant_key("swg:tenant_config", tenant_id=tid)
    try:
        raw = await database.redis_client.hget(key, _BLOCK_CONTACT_FIELD)
    except Exception:
        return DEFAULT_BLOCK_CONTACT
    if raw is None:
        return DEFAULT_BLOCK_CONTACT
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode()
    text = str(raw).strip()
    return text or DEFAULT_BLOCK_CONTACT


def _block_payload_sync(
    base: dict,
    *,
    url: str,
    identity: Identity,
    jwt_raw: str | None,
    contact: str,
) -> dict:
    tenant_id, user_id = _appeal_identity_for_block(identity, jwt_raw)
    decided_by = infer_decided_by(base)
    request_id = str(base.get("request_id") or "").strip() or str(uuid.uuid4())
    show_rbi = decide_rbi_offer({**base, "decided_by": decided_by})
    html_out = build_block_page_html(
        url,
        tenant_id,
        user_id,
        "",
        decided_by=decided_by,
        request_id=request_id,
        contact=contact,
        show_rbi=show_rbi,
    )
    out = dict(base)
    out["block_html"] = html_out
    out["decided_by"] = decided_by
    out["request_id"] = request_id
    return out


async def block_payload_async(
    base: dict,
    *,
    url: str,
    identity: Identity,
    jwt_raw: str | None,
) -> dict:
    """Async block payload builder (RBI probe + contact load)."""
    await ensure_rbi_availability_cached()
    tenant_id, _ = _appeal_identity_for_block(identity, jwt_raw)
    contact = str(base.get("block_contact") or "").strip()
    if not contact:
        contact = await _load_block_contact(tenant_id)
    return _block_payload_sync(base, url=url, identity=identity, jwt_raw=jwt_raw, contact=contact)


def _block_payload(base: dict, *, url: str, identity: Identity, jwt_raw: str | None) -> dict:
    """Attach self-service appeal ``block_html`` to a block verdict response dict."""
    _refresh_rbi_availability_cache_sync()
    tenant_id, _ = _appeal_identity_for_block(identity, jwt_raw)
    contact = str(base.get("block_contact") or "").strip() or DEFAULT_BLOCK_CONTACT
    return _block_payload_sync(base, url=url, identity=identity, jwt_raw=jwt_raw, contact=contact)