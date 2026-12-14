"""End-user timed RBI sessions (block-page self-service)."""

from __future__ import annotations

import json
import logging
import secrets
from typing import Any
from urllib.parse import urlencode, urlparse

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field, ValidationError, field_validator

from . import config, database
from .appeal_tokens import validate_appeal_origin, verify_appeal_token
from .auth import _load_jwt_public_key
from .http_client_ip import client_ip_for_rate_limit
from .redis_rate_limit import redis_rate_limit_count
from .rbi_service import (
    PURPOSE_USER_BLOCK,
    RBI_POLL_TOKEN_HEADER,
    assert_global_capacity,
    count_active_sessions,
    create_tracked_rbi_session,
    find_active_session_for_user,
    reconcile_active_sessions_with_goblin,
)

logger = logging.getLogger(__name__)

router = APIRouter()

_URL_SCHEMES = ("http", "https")


class UserRbiCreateRequest(BaseModel):
    """Create a short-lived isolated browser session from the block page."""

    url: str = Field(..., max_length=2048)
    appeal_token: str = Field(..., min_length=8, max_length=8192)
    csrf_token: str = Field(..., min_length=8, max_length=128)
    duration_minutes: int | None = Field(default=None, ge=5, le=120)

    @field_validator("url")
    @classmethod
    def _normalize_url(cls, v: str) -> str:
        raw = (v or "").strip()
        if not raw:
            raise ValueError("url required")
        if "://" not in raw:
            raw = f"https://{raw}"
        parsed = urlparse(raw)
        if parsed.scheme not in _URL_SCHEMES or not parsed.netloc:
            raise ValueError("url must be an absolute http(s) URL")
        return raw


async def _enforce_user_rbi_limits(*, tenant_id: str, user_id: str) -> None:
    """Per-user active cap + hourly rate limit (shares global RBI pool)."""
    # pf21-rbi-leak: free seats for exited containers before counting capacity.
    await reconcile_active_sessions_with_goblin()
    max_per_user = max(1, int(getattr(config, "RBI_USER_MAX_PER_USER", 1)))
    active_for_user = await count_active_sessions(tenant_id=tenant_id, requester_user_id=user_id)
    if active_for_user >= max_per_user:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"You already have an active isolated browser session ({active_for_user}/{max_per_user})",
        )

    await assert_global_capacity()

    rate_per_hour = max(1, int(getattr(config, "RBI_USER_RATE_PER_HOUR", 3)))
    if database.redis_client is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate limiting temporarily unavailable",
        )
    key = f"rbi_user_rate:{(tenant_id or 'global').strip()}:{(user_id or 'anonymous').strip()}"
    try:
        count = await redis_rate_limit_count(key, 3600)
    except Exception:
        logger.error("User RBI rate-limit Redis error", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate limiting temporarily unavailable",
        ) from None
    if count > rate_per_hour:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Isolated browser request rate limit exceeded; try again later",
        )


def _poll_token_from_request(request: Request, *, allow_query: bool = False) -> str | None:
    """Poll token from the header; the query only when ``allow_query`` (Preparing page GET).

    The proxy filter 302s the browser to ``redirect_url?poll_token=`` (it cannot add a header),
    so the page GET reads the query. The status poll is header-only: a query token there would
    land in access logs and Referer for no reason.
    """
    header = (request.headers.get(RBI_POLL_TOKEN_HEADER) or "").strip()
    if header:
        return header
    for name in ("X-Amastan-Rbi-Poll-Token", "x-rbi-poll-token"):
        alt = (request.headers.get(name) or "").strip()
        if alt:
            return alt
    if not allow_query:
        return None
    q = (request.query_params.get("poll_token") or "").strip()
    return q or None


# Page response headers: the URL may carry the poll token; keep it out of Referer and caches.
_PAGE_HEADERS = {"Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}
# r4 P4: one answer for an unknown launch and for a caller the token does not prove is the
# requester (page and status alike), so neither route tells whether a launch id exists.
_LAUNCH_NOT_FOUND = {"detail": "launch not found"}


def _launch_not_found() -> JSONResponse:
    return JSONResponse(status_code=status.HTTP_404_NOT_FOUND, content=_LAUNCH_NOT_FOUND, headers=_PAGE_HEADERS)


def _wants_form(request: Request) -> bool:
    ctype = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
    return ctype in ("application/x-www-form-urlencoded", "multipart/form-data")


async def _json_request(request: Request) -> UserRbiCreateRequest:
    """The JSON body (API callers), validated like a typed FastAPI body: 422 names the field."""
    try:
        body = await request.json()
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise RequestValidationError(
            [{"type": "json_invalid", "loc": ("body",), "msg": "JSON decode error"}]
        ) from None
    try:
        return UserRbiCreateRequest.model_validate(body)
    except ValidationError as exc:
        raise RequestValidationError(
            [{**err, "loc": ("body", *err.get("loc", ()))} for err in exc.errors()]
        ) from None


async def _authorise(req: UserRbiCreateRequest, request: Request) -> tuple[str, str]:
    """(tenant, user) the appeal token is bound to; 403 for a foreign origin, 401 for a bad token."""
    validate_appeal_origin(request, bound_url=req.url)
    try:
        tenant_id, user_id, _jti, _exp = verify_appeal_token(
            req.appeal_token,
            csrf_token=req.csrf_token,
            url=req.url,
            public_key_pem=_load_jwt_public_key(),
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid appeal_token") from exc
    return tenant_id, user_id


def _duration(req: UserRbiCreateRequest) -> int:
    default_m = int(getattr(config, "RBI_USER_DEFAULT_MINUTES", 15))
    max_m = int(getattr(config, "RBI_USER_MAX_MINUTES", 30))
    return max(5, min(int(req.duration_minutes or default_m), max_m))


@router.post("/appeal/rbi/sessions", status_code=status.HTTP_201_CREATED)
async def user_rbi_sessions_create(request: Request):
    """Open the blocked URL in a timed RBI session using the block-page appeal token.

    Served under ``/appeal/rbi`` so Envoy's existing ``/appeal*`` route reaches the classify
    sidecar (F-165). Does **not** change policy. Capacity shares the global RBI pool.

    The block page's button is a top-level form post (W3-R1 r4 ruling c), answered 303 to the
    Preparing page on this same origin, which polls for the session. An API caller posting JSON
    gets the session at once (201), as before.
    """
    if _wants_form(request):
        return await _form_launch(request)
    req = await _json_request(request)
    tenant_id, user_id = await _authorise(req, request)

    # pf21-rbi-leak: reconcile before reuse find (same order as tracked/SaaS create).
    await reconcile_active_sessions_with_goblin()
    has_active = await find_active_session_for_user(tenant_id, user_id, target_url=req.url)
    if not has_active:
        await _enforce_user_rbi_limits(tenant_id=tenant_id, user_id=user_id)

    session = await create_tracked_rbi_session(
        url=req.url,
        duration_minutes=_duration(req),
        purpose=PURPOSE_USER_BLOCK,
        created_by=user_id,
        tenant_id=tenant_id,
        requester_user_id=user_id,
        browser="firefox",
    )
    return JSONResponse(
        status_code=status.HTTP_201_CREATED,
        content=jsonable_encoder(
            {
                "status": "created",
                "session": session,
                "message": "Isolated browser session created. It will close automatically when the timer expires.",
            }
        ),
    )


async def _form_launch(request: Request) -> Response:
    """The block page's button: the same checks as for JSON, then a launch the Preparing page polls."""
    from .appeals import _answer_locale, _answer_page
    from .block_page_i18n import BLOCK_PAGE_STRINGS
    from .rbi_service import begin_saas_rbi_launch

    form = await request.form()
    locale = _answer_locale(request, form)

    def refuse(code: int) -> HTMLResponse:
        text = BLOCK_PAGE_STRINGS[locale]["rbi_error"]
        return HTMLResponse(_answer_page(locale, ok=False, text=text), status_code=code, headers=_PAGE_HEADERS)

    try:
        req = UserRbiCreateRequest(
            url=str(form.get("url") or ""),
            appeal_token=str(form.get("appeal_token") or ""),
            csrf_token=str(form.get("csrf_token") or ""),
        )
    except ValidationError:
        return refuse(status.HTTP_422_UNPROCESSABLE_ENTITY)
    try:
        tenant_id, user_id = await _authorise(req, request)
        # pf21-rbi-leak: reconcile before reuse find (same order as tracked/SaaS create).
        await reconcile_active_sessions_with_goblin()
        if not await find_active_session_for_user(tenant_id, user_id, target_url=req.url):
            await _enforce_user_rbi_limits(tenant_id=tenant_id, user_id=user_id)
    except HTTPException as exc:
        logger.info("remote-browser button refused %s: %s", exc.status_code, exc.detail)
        return refuse(exc.status_code)
    duration = _duration(req)

    async def _create() -> dict[str, Any]:
        session = await create_tracked_rbi_session(
            url=req.url,
            duration_minutes=duration,
            purpose=PURPOSE_USER_BLOCK,
            created_by=user_id,
            tenant_id=tenant_id,
            requester_user_id=user_id,
            browser="firefox",
        )
        return {
            "status": "reuse" if session.get("reused") else "ok",
            "connect_url": session.get("connect_url"),
            "rbi_session_id": session.get("rbi_session_id") or session.get("kasm_id"),
            "reused": bool(session.get("reused")),
        }

    handoff = await begin_saas_rbi_launch(
        url=req.url,
        user_id=user_id,
        tenant_id=tenant_id,
        client_ip=client_ip_for_rate_limit(request),
        create=_create,
        locale=locale,
    )
    if handoff.get("status") != "preparing" or not handoff.get("launch_id"):
        code = (
            status.HTTP_429_TOO_MANY_REQUESTS
            if handoff.get("status") == "capacity_full"
            else status.HTTP_503_SERVICE_UNAVAILABLE
        )
        return refuse(code)
    # Relative: the Preparing page is on the origin this form posted to (one origin per box).
    location = f"/appeal/rbi/launch/{handoff['launch_id']}?{urlencode({'poll_token': handoff['poll_token']})}"
    return RedirectResponse(url=location, status_code=status.HTTP_303_SEE_OTHER, headers=_PAGE_HEADERS)


async def _authorised_launch(launch_id: str, token: str | None, request: Request) -> dict[str, Any] | None:
    """The launch document when the token proves the caller is its requester, else None."""
    from .rbi_service import _launch_store_get, verify_rbi_poll_token

    doc = await _launch_store_get(launch_id)
    if doc is None:
        return None
    if not verify_rbi_poll_token(
        token,
        launch_id=launch_id,
        user_id=str(doc.get("user_id") or ""),
        client_ip=doc.get("client_ip"),
        device_id=doc.get("device_id"),
        request_client_ip=client_ip_for_rate_limit(request),
    ):
        return None
    return doc


@router.get("/appeal/rbi/launch/{launch_id}")
async def user_rbi_launch_page(launch_id: str, request: Request):
    """F-029: Preparing page that polls launch status (requester-bound poll token required).

    Never arms the launch and never redeems the ticket (r4 ruling g): a reload shows the page
    again; only the status poll (same origin, relative URL) takes the ticket.
    """
    from .block_page_i18n import pick_locale
    from .rbi_service import preparing_page_csp, preparing_safe_browser_html

    token = _poll_token_from_request(request, allow_query=True)
    doc = await _authorised_launch(launch_id, token, request)
    if doc is None:
        return _launch_not_found()
    accept = (request.headers.get("accept-language") or "").strip()
    locale = pick_locale(accept) if accept else str(doc.get("locale") or "en-US")
    nonce = secrets.token_urlsafe(16)
    # The token verified strictly (canonical base64url only), so it is the minted token itself.
    return HTMLResponse(
        preparing_safe_browser_html(
            launch_id=launch_id,
            poll_url=f"/appeal/rbi/launch/{launch_id}/status",
            poll_token=token or "",
            locale=locale,
            nonce=nonce,
        ),
        headers={**_PAGE_HEADERS, "Content-Security-Policy": preparing_page_csp(nonce)},
    )


@router.get("/appeal/rbi/launch/{launch_id}/status")
async def user_rbi_launch_status(launch_id: str, request: Request) -> JSONResponse:
    from .rbi_service import saas_rbi_launch_status

    token = _poll_token_from_request(request)
    client_ip = client_ip_for_rate_limit(request)
    st = await saas_rbi_launch_status(launch_id, poll_token=token, client_ip=client_ip)
    if st is None or not st.pop("authorized", False):
        return _launch_not_found()
    return JSONResponse(content=st, headers={"Cache-Control": "no-store"})
