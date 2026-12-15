"""ff_2: directory group → allow|block|monitor storage only (not applied to web browsing).

Redis-backed records; API always returns enforced=False. Not full SSO/MFA.
Not a new password system. Not Kerberos. Not agent enroll change.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .. import database
from ..auth import Identity, require_role

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/admin/identity", tags=["identity-team-rules"])

HONESTY = (
    "Saved for later. These group actions are not applied to web browsing on this appliance yet. "
    "Directory team web rules can map a directory group name to allow|block|monitor for storage only. "
    "Not a full SSO/MFA replacement. Not a new password system. "
    "Microsoft-via-Keycloak everyday login is documented separately; this API is group→policy storage only."
)

_REDIS_KEY = "swg:identity:team_rules:{tenant}"
ACTIONS = frozenset({"allow", "block", "monitor"})


def _claims() -> dict[str, bool]:
    return {
        "sso_replaced": False,
        "mfa_enforced_by_amastan": False,
        "new_password_system": False,
        "kerberos_required": False,
    }


class TeamRuleBody(BaseModel):
    group: str = Field(..., min_length=1, max_length=256)
    action: str = Field(..., min_length=3, max_length=16)
    note: str = Field(default="", max_length=500)


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


async def list_rules(tenant_id: str) -> dict[str, Any]:
    key = _REDIS_KEY.format(tenant=tenant_id)
    rules: list[dict[str, Any]] = []
    if database.redis_client is not None:
        try:
            raw = await database.redis_client.get(key)
            if raw:
                data = json.loads(raw if isinstance(raw, str) else raw.decode("utf-8", "ignore"))
                if isinstance(data, list):
                    rules = [r for r in data if isinstance(r, dict)]
        except Exception as exc:
            logger.debug("team_rules list skipped: %s", exc)
    return {
        "status": "ok",
        "configured": True,
        "tenant_id": tenant_id,
        "rules": rules,
        "count": len(rules),
        "enforced": False,
        "honesty": HONESTY,
        "claims": _claims(),
    }


async def upsert_rule(
    *,
    tenant_id: str,
    group: str,
    action: str,
    note: str = "",
    actor: str = "operator",
) -> dict[str, Any]:
    g = (group or "").strip()
    a = (action or "").strip().lower()
    if not g:
        raise ValueError("group required")
    if a not in ACTIONS:
        raise ValueError(f"action must be one of {sorted(ACTIONS)}")
    if database.redis_client is None:
        raise RuntimeError("redis_unavailable")
    key = _REDIS_KEY.format(tenant=tenant_id)
    current = await list_rules(tenant_id)
    rules = list(current.get("rules") or [])
    now = datetime.now(timezone.utc).isoformat()
    row = {
        "group": g,
        "action": a,
        "note": (note or "")[:500],
        "updated_at": now,
        "actor": (actor or "operator")[:128],
    }
    rules = [r for r in rules if str(r.get("group") or "").lower() != g.lower()]
    rules.append(row)
    await database.redis_client.set(key, json.dumps(rules, sort_keys=True))
    return {
        "ok": True,
        "rule": row,
        "count": len(rules),
        "enforced": False,
        "honesty": HONESTY,
        "claims": _claims(),
    }


@router.get("/team-rules")
async def get_team_rules(principal: Identity = Depends(require_role("auditor"))):
    return await list_rules(_tenant(principal))


@router.put("/team-rules")
async def put_team_rule(
    body: TeamRuleBody,
    principal: Identity = Depends(require_role("admin")),
):
    try:
        return await upsert_rule(
            tenant_id=_tenant(principal),
            group=body.group,
            action=body.action,
            note=body.note,
            actor=getattr(principal, "sub", None) or "operator",
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
