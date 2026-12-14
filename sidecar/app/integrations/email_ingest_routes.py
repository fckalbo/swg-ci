"""PR25: external mailer POST /api/v1/integrations/email/link.

Auth: admin Bearer JWT **or** X-SWG-Email-Emitter-Token matching accepted source token.
Not a mail gateway. No Rspamd. Not CRM.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator

from ..admin_identity import get_admin_identity
from ..auth import Identity
from ..correlation import store as corr_store
from ..modules import require_module
from ..rbac import principal_has_required_role, require_role
from . import email_emitter

router = APIRouter(
    prefix="/api/v1/integrations/email",
    tags=["email-emitter"],
    dependencies=[require_module("mail")],
)


class EmailLinkBody(BaseModel):
    email_id: str = Field(..., min_length=1, max_length=256)
    message_id: str | None = Field(default=None, max_length=256)
    mail_from: str | None = Field(default=None, max_length=256)
    subject: str | None = Field(default=None, max_length=512)
    link_url: str | None = Field(default=None, max_length=2048)
    host: str | None = Field(default=None, max_length=253)
    person: str | None = Field(default=None, max_length=256)
    device_id: str | None = Field(default=None, max_length=128)
    hostname: str | None = Field(default=None, max_length=255)
    site: str | None = Field(default=None, max_length=128)
    trace_id: str | None = Field(default=None, max_length=64)
    summary: str | None = Field(default=None, max_length=512)

    @field_validator("person", mode="before")
    @classmethod
    def _person_domain_user(cls, v: Any) -> Any:
        return corr_store.normalize_person(v) if v is not None else v


async def _authorize_ingest(
    request: Request,
    x_swg_email_emitter_token: str | None = Header(
        default=None, alias="X-SWG-Email-Emitter-Token"
    ),
) -> str:
    """Allow matching emitter shared secret or a console admin via ``get_admin_identity``.

    Admin Bearer / session must go through the same resolver as every other admin route
    so account, ``auth_epoch`` / ``auth_changed_at``, and ``second_step`` are checked
    fail-closed. The emitter shared secret is not a console JWT.
    """
    if await email_emitter.token_matches(x_swg_email_emitter_token):
        return "emitter-token"

    auth = (request.headers.get("Authorization") or "").strip()
    has_bearer = auth.lower().startswith("bearer ") and bool(auth[7:].strip())
    try:
        identity = await get_admin_identity(request)
    except HTTPException as exc:
        if exc.status_code in (401, 403) and not has_bearer:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="admin Bearer or X-SWG-Email-Emitter-Token required",
            ) from exc
        raise
    if principal_has_required_role(identity, "admin"):
        return str(getattr(identity, "user_id", None) or "admin")
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Insufficient permissions",
    )


@router.get("/status")
async def email_link_ingest_status(
    principal: Identity = Depends(require_role("auditor")),
) -> dict[str, Any]:
    """Mirror Admin status for CLI under /api/v1 path."""
    _ = principal
    return await email_emitter.status_payload()


@router.post("/link")
async def ingest_email_link(
    body: EmailLinkBody,
    _auth: str = Depends(_authorize_ingest),
) -> dict[str, Any]:
    """External mailer → email.link → case email_refs. Idempotent on email_id."""
    _ = _auth
    try:
        return await email_emitter.ingest_link(
            email_id=body.email_id,
            message_id=body.message_id,
            mail_from=body.mail_from,
            subject=body.subject,
            link_url=body.link_url,
            host=body.host,
            person=body.person,
            device_id=body.device_id,
            hostname=body.hostname,
            site=body.site,
            trace_id=body.trace_id,
            summary=body.summary,
        )
    except LookupError as exc:
        if str(exc) == "duplicate_email_id":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "error": "duplicate_email_id",
                    "email_id": body.email_id,
                    "honesty": email_emitter.HONESTY,
                },
            ) from exc
        raise
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        if str(exc) == "not_configured":
            raise HTTPException(
                status_code=503,
                detail={
                    "error": "not_configured",
                    "honesty": email_emitter.HONESTY,
                    "hint": "configure email integration accept --confirm first",
                },
            ) from exc
        raise HTTPException(status_code=503, detail=str(exc)) from exc


class EmailClassifyBody(BaseModel):
    """R28-E thin contract: external mailer POSTs URL for phish verdict."""

    url: str = Field(..., min_length=1, max_length=2048)
    mail_id: str | None = Field(default=None, max_length=256)
    user_id: str | None = Field(default=None, max_length=256)


@router.post("/classify")
async def classify_email_link(
    body: EmailClassifyBody,
    _auth: str = Depends(_authorize_ingest),
) -> dict[str, Any]:
    """R28-E: external mailer → /classify/phish brains. No on-box mail."""
    _ = _auth
    try:
        return await email_emitter.classify_url(
            url=body.url,
            mail_id=body.mail_id,
            user_id=body.user_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        if str(exc) == "not_configured":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED
                if False
                else status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={
                    "error": "not_configured",
                    "honesty": email_emitter.CLASSIFY_HONESTY,
                    "hint": "accept emitter source first; without accept → 401 on token path",
                },
            ) from exc
        raise HTTPException(status_code=503, detail=str(exc)) from exc
