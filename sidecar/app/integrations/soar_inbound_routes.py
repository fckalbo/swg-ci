"""BG-6: POST /api/v1/integrations/soar/inbound — token-auth ack stub."""

from __future__ import annotations

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field

from ..webhooks import inbound as soar_inbound

router = APIRouter(prefix="/api/v1/integrations/soar", tags=["soar-inbound"])


class InboundAckBody(BaseModel):
    reference: str | None = Field(default=None, max_length=256)
    case_id: str | None = Field(default=None, max_length=128)
    note: str | None = Field(default=None, max_length=512)


@router.post("/inbound")
async def soar_inbound_ack(
    body: InboundAckBody,
    x_swg_soar_token: str | None = Header(default=None, alias="X-SWG-Soar-Token"),
    authorization: str | None = Header(default=None),
):
    token = (x_swg_soar_token or "").strip()
    if not token and authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    try:
        return await soar_inbound.handle_inbound_ack(
            token=token,
            reference=body.reference,
            case_id=body.case_id,
            note=body.note,
        )
    except RuntimeError as exc:
        if str(exc) == "not_configured":
            raise HTTPException(
                status_code=503,
                detail={"error": "not_configured", "honesty": soar_inbound.HONESTY},
            ) from exc
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=401, detail="unauthorized") from exc
