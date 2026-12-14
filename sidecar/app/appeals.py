"""Public self-service URL block appeals (form POST)."""

from __future__ import annotations

import html
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlparse

from . import tld as tldextract  # offline public-suffix list (D6)
from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from . import config, database, warn_proceed
from .block_page_i18n import BLOCK_PAGE_STRINGS, pick_locale
from .appeal_tokens import canonical_appeal_url, consume_appeal_token, validate_appeal_origin, verify_appeal_token
from .auth import Identity, _load_jwt_public_key, get_tenant_key, set_identity_context, verify_token_with_fallback_async

_ENVOY_WASM_SERVICE_SUB = "envoy-wasm"
from .http_client_ip import client_ip_for_rate_limit

logger = logging.getLogger(__name__)

router = APIRouter()

APPEAL_RATE_PREFIX = "appeal_limit:"
_APPEAL_STORE_RETRY_DETAIL = (
    "Could not store your appeal. Reload the block page and submit again with a new appeal form."
)
_REFUSALS_DETAIL = "Too many refused appeals from this address. Try again later."
_LANG_TAG = re.compile(r"[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8}){0,2}")


def _appeal_rate_limit_who(resolved_user: str, client_ip: str) -> str:
    """Per-user appeal slot — anonymous submitters are keyed by client IP, not one tenant-wide slot.

    Verified anonymous appeal tokens always carry ``sub="anonymous"``, so the IP (from
    ``client_ip_for_rate_limit``) is the only stable per-person discriminator. We do not
    key on CSRF or a one-time token id: both are minted fresh on every block page and would
    let submitters rotate around the 5-minute cap.
    """
    user = (resolved_user or "anonymous").strip() or "anonymous"
    if user == "anonymous":
        return f"anonymous@{(client_ip or '').strip() or 'unknown'}"
    return user


def _daily_appeal_cap_key(
    *,
    url: str,
    client_ip: str,
    resolved_user: str,
    tenant: str = "global",
) -> str:
    """F-122: the per-person day cap of a URL, by source address + identity (not by tenant alone).

    The URL's own day cap across every submitter (``APPEAL_MAX_PER_URL_PER_DAY``) is counted too;
    this one (``APPEAL_MAX_PER_SOURCE_URL_PER_DAY``, lower) is checked first, so one person's
    repeats stop here before they use up the URL's cap for everyone else.
    """
    _ = tenant  # retained for callers; the cap is intentionally not tenant-scoped
    who = _appeal_rate_limit_who(resolved_user, client_ip)
    ip = (client_ip or "").strip() or "unknown"
    return f"{APPEAL_RATE_PREFIX}day:{ip}:{who}:{url}"


def _strip_bearer(raw: str) -> str:
    """Remove a leading ``Bearer `` prefix from a token string."""
    t = (raw or "").strip()
    if t.lower().startswith("bearer "):
        return t[7:].strip()
    return t


def _wildcard_pattern_for_url(url: str) -> str:
    """Derive a suggested ``*.registered_domain`` wildcard from a blocked URL."""
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").strip().lower()
        if not host:
            return ""
        ex = tldextract.extract(host)
        reg = (ex.registered_domain or "").strip().lower()
        if reg:
            return f"*.{reg}"
        return f"*.{host}"
    except Exception:
        return ""


@dataclass(frozen=True)
class _AppealFormIdentity:
    identity: Identity
    appeal_jti: str | None = None
    appeal_exp: int = 0


async def _appeal_identity_from_form(
    request: Request,
    *,
    url: str,
    appeal_token: str = "",
    csrf_token: str = "",
    jwt_token: str = "",
    tenant_id_form: str = "",
    user_id_form: str = "",
) -> _AppealFormIdentity:
    """
    Resolve submitter identity from a signed appeal token (block page) or verified classify JWT.

    Bare ``tenant_id`` / ``user_id`` form fields are never trusted without a valid appeal token.
    """
    token = _strip_bearer(jwt_token)
    appeal_raw = (appeal_token or "").strip()
    appeal_jti: str | None = None
    appeal_exp = 0

    if appeal_raw:
        validate_appeal_origin(request, bound_url=url)
        try:
            tenant_id, user_id, jti, exp = verify_appeal_token(
                appeal_raw,
                csrf_token=csrf_token,
                url=url,
                public_key_pem=_load_jwt_public_key(),
            )
            appeal_jti = jti
            appeal_exp = exp or 0
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid appeal_token") from exc
        identity = Identity(tenant_id=tenant_id, user_id=user_id, claims={}, roles=[])
    elif token:
        try:
            identity = await verify_token_with_fallback_async(
                token,
                default_tenant="global",
                expected_audience=config.JWT_AUDIENCE_CLASSIFY,
            )
        except Exception as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid jwt_token") from exc
    else:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="appeal_token or jwt_token required",
        )

    if identity.user_id == _ENVOY_WASM_SERVICE_SUB:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Appeals require a signed appeal_token from the block page (classify service JWT is not an end-user identity)",
        )

    if tenant_id_form and tenant_id_form != identity.tenant_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="tenant_id mismatch")
    if user_id_form and user_id_form != identity.user_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="user_id mismatch")

    set_identity_context(identity.tenant_id, identity.user_id)
    return _AppealFormIdentity(identity=identity, appeal_jti=appeal_jti, appeal_exp=appeal_exp)


def _answer_locale(request: Request, form) -> str:
    """The language of the page that posted: the block page's form says it (``lang``), else the browser's
    Accept-Language; never the raw value (a code of BLOCK_PAGE_STRINGS, English when nothing matches)."""
    lang = str((form.get("lang") if form is not None else "") or "").strip()
    if lang and _LANG_TAG.fullmatch(lang):
        return pick_locale(lang)
    return pick_locale(request.headers.get("accept-language") or "")


def _answer_page(locale: str, *, ok: bool, text: str, title: str = "") -> str:
    """The small page a browser shows after the form post: one sentence, in the block page's language."""
    copy = BLOCK_PAGE_STRINGS[locale]
    esc = lambda v: html.escape(v or "", quote=True)  # noqa: E731  (attributes)
    text_esc = lambda v: html.escape(v or "", quote=False)  # noqa: E731  (element text)
    colours = "color:#166534;background:#dcfce7;border:1px solid #22c55e" if ok else (
        "color:#7f1d1d;background:#fee2e2;border:1px solid #ef4444")
    heading = f"<strong>{text_esc(title)}</strong><br/>" if title else ""
    return (
        f'<!DOCTYPE html>\n<html lang="{esc(copy["lang"])}" dir="{esc(copy["dir"])}"><head><meta charset="utf-8"/>'
        f"<title>{text_esc(title or copy['title'])}</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem;line-height:1.5;}"
        f".box{{{colours};border-radius:8px;padding:1rem;}}</style></head>"
        f'<body><div class="box">{heading}{text_esc(text)}</div></body></html>'
    )


def _appeal_success_html(locale: str = "en-US") -> str:
    """Minimal HTML confirmation page returned after a successful appeal, in the block page's language."""
    return _answer_page(locale, ok=True, text=BLOCK_PAGE_STRINGS[locale]["appeal_ok"])


def _refusal_text_key(exc: HTTPException) -> str:
    """Which sentence tells the person what to do about this refusal. Never the detail itself."""
    detail = str(exc.detail or "")
    if exc.status_code == 429:
        return "appeal_err_wait" if "5 minutes" in detail else "appeal_err_too_many"
    if exc.status_code == 401 or (exc.status_code == 503 and "Reload" in detail):
        return "appeal_err_reload"
    if exc.status_code >= 500:
        return "appeal_err_busy"
    return "appeal_err_refused"


def _wants_html(request: Request) -> bool:
    """A browser's form post asks for a page (Accept: text/html); an API caller gets the JSON detail."""
    return "text/html" in (request.headers.get("accept") or "").lower()


def _refusal_answer(request: Request, form, exc: HTTPException):
    if not _wants_html(request):
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)
    locale = _answer_locale(request, form)
    copy = BLOCK_PAGE_STRINGS[locale]
    page = _answer_page(locale, ok=False, title=copy["appeal_err_title"], text=copy[_refusal_text_key(exc)])
    headers = {**(exc.headers or {}), "cache-control": "no-store"}
    return HTMLResponse(page, status_code=exc.status_code, headers=headers)


def _refusals_key(client_ip: str) -> str:
    return get_tenant_key(f"{APPEAL_RATE_PREFIX}refused:ip:{client_ip}", tenant_id="global")


async def _refusals_within_limit(client_ip: str) -> None:
    """A flood of refused posts from one address stops here (a refusal no longer takes the 5-minute slot)."""
    try:
        raw = await database.redis_client.get(_refusals_key(client_ip))
    except Exception:
        logger.error("Appeal refusal-limit Redis error", exc_info=True)
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Rate limiting temporarily unavailable")
    try:
        count = int(raw or 0)
    except (TypeError, ValueError):
        count = 0
    if count >= int(config.APPEAL_MAX_REFUSALS_PER_HOUR):
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=_REFUSALS_DETAIL)


async def _count_refusal(client_ip: str) -> None:
    try:
        from .redis_rate_limit import redis_rate_limit_count

        await redis_rate_limit_count(_refusals_key(client_ip), 3600)
    except Exception:
        # The refusal stands either way; the limit is only as good as Redis.
        logger.warning("Appeal refusal count not recorded (Redis)", exc_info=True)


async def _release_slot(rl_key: str) -> None:
    """Give the 5-minute slot back: the appeal was not stored."""
    try:
        await database.redis_client.delete(rl_key)
    except Exception:
        logger.warning("Appeal slot not released (Redis); it expires in 5 minutes", exc_info=True)


def _validate_proceed_origin(request: Request, url: str) -> None:
    """The Continue form lives on the warned site's page, so its origin is that site (or the appeal vhost)."""
    parsed = urlparse(url)
    allowed = {f"{parsed.scheme}://{parsed.netloc}".lower()}
    base = urlparse((config.APPEAL_BASE_URL or "").strip())
    if base.scheme and base.netloc:
        allowed.add(f"{base.scheme}://{base.netloc}".lower())
    origin = (request.headers.get("origin") or "").strip()
    if origin and origin.lower() != "null":
        if origin.lower() not in allowed:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid Origin")
        return
    ref = urlparse((request.headers.get("referer") or "").strip())
    if ref.scheme and ref.netloc:
        if f"{ref.scheme}://{ref.netloc}".lower() not in allowed:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid Referer")
        return
    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Origin or Referer required")


async def _submit_proceed(request: Request, form) -> RedirectResponse:
    """D14 "Continue anyway": remember this user's choice for this host, log it, go back to the site."""
    url = str(form.get("url") or "").strip()
    target = warn_proceed.safe_redirect_target(url)
    if not target:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="http(s) url required")
    if config.AI_ONLY_ACTION != "warn":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="AI warnings are off")
    _validate_proceed_origin(request, url)
    try:
        tenant, user, ip = warn_proceed.verify_proceed_token(
            str(form.get("proceed_token") or ""),
            csrf_token=str(form.get("csrf_token") or ""),
            url=url,
            public_key_pem=_load_jwt_public_key(),
        )
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid proceed_token") from exc
    set_identity_context(tenant, user)
    try:
        await warn_proceed.record_proceed(tenant_id=tenant, user_id=user, url=url, client_ip=ip)
    except Exception as exc:
        logger.error("warn-proceed Redis write failed", exc_info=True)
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Please retry shortly") from exc
    logger.info("[D14] warning accepted tenant=%s user=%s host=%s", tenant, user, urlparse(url).hostname)
    if database.mongo_collection is not None:
        try:
            await database.mongo_collection.database["warn_proceeds"].insert_one(
                {
                    "url": url,
                    "host": (urlparse(url).hostname or "").lower(),
                    "user_id": user,
                    "tenant_id": tenant,
                    "client_ip": ip or None,
                    "ttl_seconds": int(config.WARN_PROCEED_TTL_SECONDS),
                    "created_at": datetime.now(timezone.utc),
                }
            )
        except Exception:
            logger.warning("warn-proceed audit insert failed (choice still applied)", exc_info=True)
    return RedirectResponse(url=target, status_code=status.HTTP_303_SEE_OTHER, headers={"cache-control": "no-store"})


@router.get("/appeal")
async def appeal_get(request: Request) -> HTMLResponse:
    """Health check for block-page appeal links (GET/HEAD must not 403)."""
    client_ip = client_ip_for_rate_limit(request)
    ip_key = get_tenant_key(f"{APPEAL_RATE_PREFIX}get:ip:{client_ip}", tenant_id="global")
    try:
        from .redis_rate_limit import redis_rate_limit_count

        if await redis_rate_limit_count(ip_key, 3600) > 20:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many requests to /appeal",
            )
    except HTTPException:
        raise
    except Exception:
        logger.warning("GET /appeal rate-limit check failed", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate limiting temporarily unavailable",
        )
    return HTMLResponse(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"/>"
        "<title>Appeal</title></head><body><p>Use the block page form to submit an appeal (POST).</p></body></html>",
        status_code=200,
        headers={"cache-control": "no-store"},
    )


@router.post("/appeal")
async def submit_appeal(request: Request):
    """Accept a browser form appeal, rate-limit per user, and store in MongoDB.

    ``action=proceed`` is the D14 warning page's "Continue anyway" (see ``warn_proceed``).
    A refusal is logged with its reason and answered with a page in the block page's language for a
    browser's form post, the JSON detail for an API caller (W2-PF9). Refusals have their own hourly
    limit per address; the 5-minute slot is taken by a stored appeal only.
    """
    form = await request.form()
    client_ip = client_ip_for_rate_limit(request)
    try:
        await _refusals_within_limit(client_ip)
        if str(form.get("action") or "").strip().lower() == "proceed":
            return await _submit_proceed(request, form)
        await _store_appeal(request, form, client_ip)
    except HTTPException as exc:
        logger.info("appeal refused %s: %s", exc.status_code, exc.detail)
        if 400 <= exc.status_code < 500:
            await _count_refusal(client_ip)
        return _refusal_answer(request, form, exc)
    return HTMLResponse(content=_appeal_success_html(_answer_locale(request, form)), status_code=200)


async def _store_appeal(request: Request, form, client_ip: str) -> None:
    """Every check of a block-page appeal, then the stored row. Raises HTTPException for a refusal."""
    url = str(form.get("url") or "").strip()
    reason = str(form.get("reason") or "")
    appeal_token = str(form.get("appeal_token") or "")
    csrf_token = str(form.get("csrf_token") or "")
    jwt_token = str(form.get("jwt_token") or "")
    tenant_id_form = str(form.get("tenant_id") or "").strip()
    user_id_form = str(form.get("user_id") or "").strip()

    if not url:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="url required")
    url = canonical_appeal_url(url)

    form_identity = await _appeal_identity_from_form(
        request,
        url=url,
        appeal_token=appeal_token,
        csrf_token=csrf_token,
        jwt_token=jwt_token,
        tenant_id_form=tenant_id_form,
        user_id_form=user_id_form,
    )
    identity = form_identity.identity
    tenant = (identity.tenant_id or "global").strip() or "global"
    resolved_user = (identity.user_id or "anonymous").strip() or "anonymous"

    rate_who = _appeal_rate_limit_who(resolved_user, client_ip)
    rl_key = get_tenant_key(f"{APPEAL_RATE_PREFIX}{rate_who}", tenant_id=tenant)
    try:
        ok = await database.redis_client.set(rl_key, "1", nx=True, ex=300)
    except Exception:
        logger.error("Appeal rate-limit Redis error", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate limiting temporarily unavailable",
        )
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="You can submit at most one appeal every 5 minutes.",
        )
    try:
        await _checked_and_stored(form_identity, url=url, reason=reason, tenant=tenant,
                                  resolved_user=resolved_user, client_ip=client_ip)  # fmt: skip
    except Exception:
        # Only a stored appeal takes the slot: a refusal after this point (the token already used, a
        # flood limit, the store down) gives it back (W2-PF9; QA's next valid appeal got 429).
        await _release_slot(rl_key)
        raise


async def _checked_and_stored(form_identity, *, url: str, reason: str, tenant: str, resolved_user: str,
                              client_ip: str) -> None:  # fmt: skip
    ip_key = get_tenant_key(f"{APPEAL_RATE_PREFIX}ip:{client_ip}", tenant_id=tenant)
    try:
        from .redis_rate_limit import redis_rate_limit_count

        ip_count = await redis_rate_limit_count(ip_key, 3600)
        if ip_count > 20:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many appeals from this address",
            )
    except HTTPException:
        raise
    except Exception:
        logger.error("Appeal IP rate-limit Redis error", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate limiting temporarily unavailable",
        )

    source_cap = max(1, int(getattr(config, "APPEAL_MAX_PER_SOURCE_URL_PER_DAY", 5) or 5))
    url_cap = max(1, int(getattr(config, "APPEAL_MAX_PER_URL_PER_DAY", 50) or 50))
    # Per person first (global, not tenant-keyed: the same person+address cannot rotate tenants
    # around it), then the URL's own cap across every submitter (restored, W3-R1 r4).
    source_rl_key = _daily_appeal_cap_key(
        url=url, client_ip=client_ip, resolved_user=resolved_user, tenant=tenant
    )
    url_rl_key = get_tenant_key(f"{APPEAL_RATE_PREFIX}url:{url}", tenant_id=tenant)
    try:
        from .redis_rate_limit import redis_rate_limit_count

        if await redis_rate_limit_count(source_rl_key, 86400) > source_cap:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many appeals for this URL today",
            )
        url_count = await redis_rate_limit_count(url_rl_key, 86400)
        if url_count > url_cap:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many appeals for this URL today",
            )
    except HTTPException:
        raise
    except Exception:
        logger.error("Appeal per-URL rate-limit Redis error", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate limiting temporarily unavailable",
        )

    if form_identity.appeal_jti:
        try:
            await consume_appeal_token(form_identity.appeal_jti, exp=form_identity.appeal_exp)
        except HTTPException:
            raise
        except Exception as exc:
            logger.error("Appeal token consume failed", exc_info=True)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Please retry shortly",
            ) from exc

    wildcard_pattern = _wildcard_pattern_for_url(url)
    if wildcard_pattern:
        sug = get_tenant_key("swg:suggested_wildcards", tenant_id=tenant)
        try:
            await database.redis_client.sadd(sug, wildcard_pattern)
        except Exception as exc:
            logger.warning("Appeal: could not add suggested wildcard %s: %s", wildcard_pattern, exc)

    now = datetime.now(timezone.utc)
    doc = {
        "url": url,
        "reason": reason.strip()[:4000],
        "user_id": resolved_user,
        "tenant_id": tenant,
        "wildcard_pattern": wildcard_pattern,
        "created_at": now,
        "status": "pending",
    }
    if database.appeals_collection is None:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Appeals storage not initialized")
    try:
        await database.appeals_collection.insert_one(doc)
    except Exception as exc:
        logger.exception("Appeal insert failed")
        detail = _APPEAL_STORE_RETRY_DETAIL if form_identity.appeal_jti else "Appeal storage unavailable"
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=detail) from exc
