"""Settings › Email: mail server settings (superadmin), test email and delivery log (admin)."""

from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException

from ..auth import Identity
from ..rbac import require_role
from . import client

from ..modules import require_module

router = APIRouter(
    prefix="/admin/mail",
    tags=["mail"],
    dependencies=[require_module("mail")],
)


def _actor(p: Identity) -> str:
    return str(getattr(p, "user_id", "") or "admin")


async def _audit(user: str, action: str, details: dict) -> None:
    try:
        from .. import database
        from ..admin_audit_chain import append_admin_audit_entry

        if database.admin_audit_collection is not None and database.admin_audit_meta_collection is not None:
            await append_admin_audit_entry(
                database.admin_audit_collection, meta_coll=database.admin_audit_meta_collection,
                user_id=user, tenant_id="global", action=action, details=details,
            )
    except Exception:
        pass


async def _engine(method: str, path: str, **kw):
    try:
        return await client.call(method, path, **kw)
    except client.MailEngineUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/status")
async def mail_status(principal: Identity = Depends(require_role("admin"))):
    _ = principal
    if not client.enabled():
        return {"enabled": False, "honesty": "Mail engine is off (compose profile `mail`, FF_MAIL_ENGINE_ENABLED)."}
    return {"enabled": True, "settings": await _engine("GET", "/v1/settings")}


@router.get("/settings")
async def get_mail_settings(principal: Identity = Depends(require_role("admin"))):
    _ = principal
    return await _engine("GET", "/v1/settings")


@router.put("/settings")
async def put_mail_settings(body: dict = Body(...), principal: Identity = Depends(require_role("superadmin"))):
    user = _actor(principal)
    saved = await _engine("PUT", "/v1/settings", json=body, actor=user)
    await _audit(user, "mail.settings_updated", {
        "host": saved.get("host"), "port": saved.get("port"), "security": saved.get("security"),
        "password_changed": body.get("password") is not None,
    })
    return saved


@router.post("/test")
async def send_test_mail(body: dict = Body(...), principal: Identity = Depends(require_role("admin"))):
    user = _actor(principal)
    result = await _engine("POST", "/v1/test", json={"to": body.get("to")}, actor=user, timeout=90.0)
    await _audit(user, "mail.test_sent", {"to": body.get("to"), "status": result.get("status")})
    return result


@router.get("/deliveries")
async def mail_deliveries(limit: int = 50, principal: Identity = Depends(require_role("admin"))):
    _ = principal
    return await _engine("GET", "/v1/deliveries", params={"limit": max(1, min(limit, 200))})


@router.get("/chat")
async def chat_channels(principal: Identity = Depends(require_role("admin"))):
    """Teams / Slack / webhook channels for System and Security problems (URLs masked)."""
    _ = principal
    return await _engine("GET", "/v1/chat")


@router.post("/chat")
async def chat_add(body: dict = Body(...), principal: Identity = Depends(require_role("superadmin"))):
    user = _actor(principal)
    out = await _engine("POST", "/v1/chat", json={"url": body.get("url")}, actor=user)
    await _audit(user, "mail.chat_channel_added", {"count": len(out.get("channels") or [])})
    return out


@router.delete("/chat/{index}")
async def chat_remove(index: int, principal: Identity = Depends(require_role("superadmin"))):
    user = _actor(principal)
    out = await _engine("DELETE", f"/v1/chat/{int(index)}", actor=user)
    await _audit(user, "mail.chat_channel_removed", {"index": int(index)})
    return out


@router.post("/chat/test")
async def chat_test(principal: Identity = Depends(require_role("admin"))):
    user = _actor(principal)
    import time

    return await _engine("POST", "/v1/notify", json={
        "title": "[Amastan] Test message",
        "body": "This channel will receive System and Security problems from your Amastan appliance.",
        "idempotency_key": f"chat-test:{user}:{int(time.time())}",
    }, actor=user, timeout=40.0)


@router.get("/snmp")
async def snmp_settings(principal: Identity = Depends(require_role("admin"))):
    """SNMP trap destination for System / Security problems (community never returned)."""
    _ = principal
    return await _engine("GET", "/v1/snmp")


@router.put("/snmp")
async def snmp_settings_put(body: dict = Body(...), principal: Identity = Depends(require_role("superadmin"))):
    user = _actor(principal)
    out = await _engine("PUT", "/v1/snmp", json=body, actor=user)
    await _audit(user, "mail.snmp_updated", {"host": out.get("host"), "port": out.get("port"), "enabled": out.get("enabled")})
    return out


@router.post("/snmp/test")
async def snmp_test(principal: Identity = Depends(require_role("admin"))):
    user = _actor(principal)
    import time

    return await _engine("POST", "/v1/snmp/trap", json={
        "title": "Amastan test trap", "severity": "info", "category": "system", "key": "test",
        "state": "test", "test": True, "idempotency_key": f"snmp-test:{user}:{int(time.time())}",
    }, actor=user, timeout=20.0)


@router.get("/sync")
async def graph_sync_get(principal: Identity = Depends(require_role("admin"))):
    """Microsoft 365 mailbox sync (read-only). Client secret never returned."""
    _ = principal
    return await _engine("GET", "/v1/sync/graph")


@router.put("/sync")
async def graph_sync_put(body: dict = Body(...), principal: Identity = Depends(require_role("superadmin"))):
    user = _actor(principal)
    out = await _engine("PUT", "/v1/sync/graph", json=body, actor=user)
    await _audit(user, "mail.graph_sync_updated", {"mailboxes": len(out.get("mailboxes") or []), "enabled": out.get("enabled"),
                                                    "secret_changed": body.get("client_secret") is not None})
    return out


@router.post("/sync/test")
async def graph_sync_test(principal: Identity = Depends(require_role("admin"))):
    _ = principal
    return await _engine("POST", "/v1/sync/graph/test", timeout=40.0)


@router.post("/sync/run")
async def graph_sync_run(principal: Identity = Depends(require_role("admin"))):
    user = _actor(principal)
    out = await _engine("POST", "/v1/sync/graph/run", timeout=120.0)
    await _audit(user, "mail.graph_sync_run", {"messages": out.get("messages")})
    return out
