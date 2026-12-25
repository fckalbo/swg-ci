"""System › Settings › Email: mail server settings (superadmin), test email and delivery log (admin).

W9-5 (R2): every change (settings, chat channels, SNMP, Microsoft 365 sync) goes through
``guarded_admin_change``: the started row is written before the mail engine is called, so with the
audit trail down nothing changes and nothing is sent. Trail rows never carry a link, token or key.
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable, Literal

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool

from .. import admin_audit_chain
from ..auth import Identity
from ..rbac import require_role
from . import client, pagerduty

from ..modules import require_module

router = APIRouter(
    prefix="/admin/mail",
    tags=["mail"],
    dependencies=[require_module("mail")],
)


class ChatChannelBody(BaseModel):
    """One chat channel form (W9-5 §1). The server builds the Apprise URL; ``url`` alone is the
    "Other webhook (advanced)" link or an old-style Apprise URL, checked the same way."""

    model_config = ConfigDict(extra="forbid")

    type: str | None = Field(default=None, max_length=32)
    webhook_url: str | None = Field(default=None, max_length=2048)
    bot_token: str | None = Field(default=None, max_length=256)
    chat_id: str | None = Field(default=None, max_length=128)
    # Kept so an old PagerDuty form gets the engine's own refusal (pagerduty_via_alert_service),
    # not a bare "extra field" (CTO Q2: Alertmanager sends PagerDuty; see /admin/mail/pagerduty).
    routing_key: str | None = Field(default=None, max_length=128)
    region: str | None = Field(default=None, max_length=8)
    url: str | None = Field(default=None, max_length=2048)
    # W9-5b (CTO Q2): the channel's clear name (not secret; checked by chat.check_name).
    name: str | None = Field(default=None, max_length=256)


_LINK_FIELDS = ("type", "webhook_url", "bot_token", "chat_id", "routing_key", "region", "url")


def _clear_name(value: str | None) -> str | None:
    """The engine's own name rule, run before the trail row so a refused value (perhaps a pasted
    link) is never written there. 422 with the named code; the value is not repeated."""
    if value is None:
        return None
    from ..mail_engine import chat as chat_rules

    try:
        return chat_rules.check_name(value)
    except chat_rules.ChannelRefused as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


class ReplaceChatChannelBody(ChatChannelBody):
    """W9-5b (CTO Q1): a new link for the channel at ``{index}``; ``id`` is the row the console showed."""

    id: str = Field(..., min_length=1, max_length=64)


class PagerDutyKeyBody(BaseModel):
    """The Events API v2 integration key Alertmanager sends PagerDuty pages with (write-only)."""

    model_config = ConfigDict(extra="forbid")

    routing_key: str = Field(..., max_length=128)
    # CTO Q11: PagerDuty's service region, mapped to its documented endpoint; never a URL.
    region: Literal["us", "eu"] = "us"


class ChatPrivacyBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    include_names: StrictBool


class ChatPreviewBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str = Field(..., max_length=32)
    include_names: StrictBool = False


def _actor(p: Identity) -> str:
    return str(getattr(p, "user_id", "") or "admin")


async def _guarded(
    request: Request,
    principal: Identity,
    action: str,
    started: dict[str, Any],
    perform: Callable[[], Awaitable[Any]],
    completed: Callable[[Any], dict[str, Any]] | None = None,
) -> Any:
    return await admin_audit_chain.guarded_admin_change(
        request, user_id=_actor(principal), tenant_id="global", action=action,
        started_details=started, perform=perform, completed_details=completed,
    )


async def _engine(method: str, path: str, *, keep: tuple[int, ...] = (), **kw):
    """Engine refusals answer 422, except the statuses in ``keep``, passed on as the engine said them."""
    try:
        return await client.call(method, path, **kw)
    except client.MailEngineUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except client.MailEngineAnswer as exc:
        if exc.status_code in keep:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        raise HTTPException(status_code=422, detail=str(exc)) from exc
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
async def put_mail_settings(request: Request, body: dict = Body(...),
                            principal: Identity = Depends(require_role("superadmin"))):
    user = _actor(principal)
    return await _guarded(
        request, principal, "mail.settings_updated",
        {"host": str(body.get("host") or "")[:253], "port": body.get("port"),
         "security": str(body.get("security") or "")[:16], "password_changed": body.get("password") is not None},
        lambda: _engine("PUT", "/v1/settings", json=body, actor=user),
        lambda saved: {"host": saved.get("host"), "port": saved.get("port"), "security": saved.get("security")},
    )


@router.post("/test")
async def send_test_mail(request: Request, body: dict = Body(...),
                         principal: Identity = Depends(require_role("admin"))):
    user = _actor(principal)
    return await _guarded(
        request, principal, "mail.test_sent", {"to": body.get("to")},
        lambda: _engine("POST", "/v1/test", json={"to": body.get("to")}, actor=user, timeout=90.0),
        lambda result: {"status": result.get("status")},
    )


@router.get("/deliveries")
async def mail_deliveries(limit: int = 50, principal: Identity = Depends(require_role("admin"))):
    _ = principal
    return await _engine("GET", "/v1/deliveries", params={"limit": max(1, min(limit, 200))})


@router.get("/chat")
async def chat_channels(principal: Identity = Depends(require_role("admin"))):
    """Named chat channels for System and Security problems (labels only, never the link)."""
    _ = principal
    return await _engine("GET", "/v1/chat")


@router.post("/chat")
async def chat_add(request: Request, body: ChatChannelBody,
                   principal: Identity = Depends(require_role("superadmin"))):
    user = _actor(principal)
    form = body.model_dump(exclude_none=True)
    name = _clear_name(body.name)
    named = {"name": name} if name is not None else {}

    def done(out: dict) -> dict:
        rows = out.get("channels") or []
        return {"count": len(rows), "index": len(rows) - 1, "type": rows[-1].get("type") if rows else None,
                **named}

    return await _guarded(
        request, principal, "mail.chat_channel_added", {"type": str(form.get("type") or "url")[:32], **named},
        lambda: _engine("POST", "/v1/chat", json=form, actor=user),
        done,
    )


@router.delete("/chat/{index}")
async def chat_remove(request: Request, index: int, principal: Identity = Depends(require_role("superadmin"))):
    user = _actor(principal)
    return await _guarded(
        request, principal, "mail.chat_channel_removed", {"index": int(index)},
        lambda: _engine("DELETE", f"/v1/chat/{int(index)}", actor=user),
        lambda out: {"count": len(out.get("channels") or [])},
    )


@router.put("/chat/{index}")
async def chat_replace(request: Request, index: int, body: ReplaceChatChannelBody,
                       principal: Identity = Depends(require_role("superadmin"))):
    """W9-5b (CTO Q1, Q2): a new link for one channel, through the add path's checks, and/or a new
    name. A new link is a new destination: same id, no last-sent / last-error, names off. A name alone
    is a rename (the link is not re-checked). Unknown index 404, another id 409."""
    user = _actor(principal)
    form = body.model_dump(exclude_none=True)
    name = _clear_name(body.name)
    named = {"name": name} if name is not None else {}
    if not any(k in form for k in _LINK_FIELDS):
        if name is None:
            raise HTTPException(status_code=422, detail="refused (nothing_to_change): give a new link, a new name, or both")

        def renamed(out: dict) -> dict:
            changed = out.get("changed") or {}
            return {k: changed.get(k) for k in ("index", "id", "type", "name", "previous_name")}

        return await _guarded(
            request, principal, "mail.chat_channel_renamed", {"index": int(index), "id": body.id, **named},
            lambda: _engine("PUT", f"/v1/chat/{int(index)}", json=form, actor=user, keep=(404, 409)),
            renamed,
        )

    def done(out: dict) -> dict:
        changed = out.get("changed") or {}
        return {k: changed.get(k) for k in ("index", "id", "type", "previous_type", "previous_refused_reason",
                                             "names_reset", "name")}

    return await _guarded(
        request, principal, "mail.chat_channel_replaced",
        {"index": int(index), "id": body.id, "type": str(form.get("type") or "url")[:32], **named},
        lambda: _engine("PUT", f"/v1/chat/{int(index)}", json=form, actor=user, keep=(404, 409)),
        done,
    )


@router.put("/chat/{index}/privacy")
async def chat_privacy(request: Request, index: int, body: ChatPrivacyBody,
                       principal: Identity = Depends(require_role("superadmin"))):
    """W9-5 §3.3: send user names to this channel or not (off by default)."""
    user = _actor(principal)
    return await _guarded(
        request, principal, "mail.chat_channel_privacy_changed",
        {"index": int(index), "include_names": body.include_names},
        lambda: _engine("PUT", f"/v1/chat/{int(index)}/privacy", json={"include_names": body.include_names},
                        actor=user),
        lambda out: {"type": (out.get("changed") or {}).get("type"),
                     "previous": (out.get("changed") or {}).get("previous")},
    )


@router.post("/chat/preview")
async def chat_preview(body: ChatPreviewBody, principal: Identity = Depends(require_role("admin"))):
    """W9-5 §3.5: the exact posts a channel of this type would receive (no secret, no change)."""
    _ = principal
    return await _engine("POST", "/v1/chat/preview", json=body.model_dump())


@router.post("/chat/test")
async def chat_test(request: Request, principal: Identity = Depends(require_role("admin"))):
    """Every channel at once (the console before W9-5's per-channel test); same checks as alerts."""
    user = _actor(principal)
    import time

    return await _guarded(
        request, principal, "mail.chat_test_sent", {},
        lambda: _engine("POST", "/v1/notify", json={
            "title": "[Amastan] Test message",
            "body": "This channel will receive System and Security problems from your Amastan appliance.",
            "idempotency_key": f"chat-test:{user}:{int(time.time())}",
        }, actor=user, timeout=40.0),
        lambda out: {"status": out.get("status"), "reason": out.get("reason"), "refused": out.get("refused")},
    )


@router.post("/chat/{index}/test")
async def chat_test_one(request: Request, index: int, principal: Identity = Depends(require_role("admin"))):
    """W9-5 §4: the test message to this channel only; kept as its last-sent / last-error."""
    user = _actor(principal)
    return await _guarded(
        request, principal, "mail.chat_channel_tested", {"index": int(index)},
        lambda: _engine("POST", f"/v1/chat/{int(index)}/test", actor=user, timeout=40.0),
        lambda out: {"type": out.get("type"), "result": out.get("status"), "reason": out.get("reason")},
    )


@router.get("/snmp")
async def snmp_settings(principal: Identity = Depends(require_role("admin"))):
    """SNMP trap destination for System / Security problems (community never returned)."""
    _ = principal
    return await _engine("GET", "/v1/snmp")


@router.put("/snmp")
async def snmp_settings_put(request: Request, body: dict = Body(...),
                            principal: Identity = Depends(require_role("superadmin"))):
    user = _actor(principal)
    return await _guarded(
        request, principal, "mail.snmp_updated",
        {"host": str(body.get("host") or "")[:253], "port": body.get("port"), "enabled": body.get("enabled")},
        lambda: _engine("PUT", "/v1/snmp", json=body, actor=user),
        lambda out: {"host": out.get("host"), "port": out.get("port"), "enabled": out.get("enabled")},
    )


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
async def graph_sync_put(request: Request, body: dict = Body(...),
                         principal: Identity = Depends(require_role("superadmin"))):
    user = _actor(principal)
    return await _guarded(
        request, principal, "mail.graph_sync_updated", {"secret_changed": body.get("client_secret") is not None},
        lambda: _engine("PUT", "/v1/sync/graph", json=body, actor=user),
        lambda out: {"mailboxes": len(out.get("mailboxes") or []), "enabled": out.get("enabled")},
    )


@router.post("/sync/test")
async def graph_sync_test(principal: Identity = Depends(require_role("admin"))):
    _ = principal
    return await _engine("POST", "/v1/sync/graph/test", timeout=40.0)


@router.post("/sync/run")
async def graph_sync_run(request: Request, principal: Identity = Depends(require_role("admin"))):
    return await _guarded(
        request, principal, "mail.graph_sync_run", {},
        lambda: _engine("POST", "/v1/sync/graph/run", timeout=120.0),
        lambda out: {"messages": out.get("messages")},
    )


# --- PagerDuty through Alertmanager (W9-5, CTO Q2 and Q7) ---------------------------------------


def _pd_local(fn: Callable[[], Any]) -> Callable[[], Awaitable[Any]]:
    async def perform() -> Any:
        try:
            fn()
        except pagerduty.NotAvailable as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except OSError as exc:
            raise HTTPException(status_code=503, detail=f"the key file cannot be written ({type(exc).__name__})") from exc
        return await pagerduty.status()

    return perform


@router.get("/pagerduty")
async def pagerduty_status(principal: Identity = Depends(require_role("admin"))):
    """Whether the key is saved and whether the running Alertmanager sends to PagerDuty (never the key)."""
    _ = principal
    return await pagerduty.status()


@router.put("/pagerduty")
async def pagerduty_save(request: Request, body: PagerDutyKeyBody,
                         principal: Identity = Depends(require_role("superadmin"))):
    return await _guarded(
        request, principal, "mail.pagerduty_key_saved", {"replaces": pagerduty.key_saved(), "region": body.region},
        _pd_local(lambda: pagerduty.save_key(body.routing_key, body.region)),
        lambda out: {"state": out.get("state"), "region": out.get("region")},
    )


# CTO Q3: what a test page proves, said with every answer.
PAGERDUTY_TEST_NOTE = ("This proves the key and the region; it does not prove that the alert service has "
                       "loaded the key.")


@router.post("/pagerduty/test")
async def pagerduty_test(request: Request, principal: Identity = Depends(require_role("superadmin"))):
    """W9-5b (CTO Q3): one test page (a trigger, then a resolve), sent by the mail engine with the saved
    key through its pinned egress. The key never travels in a request and is never answered, logged or
    audited. 409 not_available (no key volume) or not_configured (no key)."""
    user = _actor(principal)

    async def perform() -> dict[str, Any]:
        for state, ready in (("not_available", pagerduty.KEY_DIR.is_dir), ("not_configured", pagerduty.key_saved)):
            if not ready():
                raise HTTPException(status_code=409, detail={"state": state, "message": pagerduty.MESSAGES[state]})
        sent = await _engine("POST", "/v1/pagerduty/test", actor=user, timeout=60.0, keep=(409,))
        return {**sent, "alert_service": await pagerduty.status(), "note": PAGERDUTY_TEST_NOTE}

    return await _guarded(
        request, principal, "mail.pagerduty_test_sent",
        {"region": pagerduty.saved_region() if pagerduty.key_saved() else None},
        perform,
        lambda out: {"result": out.get("result"), "reason": out.get("reason"),
                     "resolve": (out.get("resolve") or {}).get("result"), "region": out.get("region")},
    )


@router.delete("/pagerduty")
async def pagerduty_remove(request: Request, principal: Identity = Depends(require_role("superadmin"))):
    return await _guarded(
        request, principal, "mail.pagerduty_key_removed", {"key_saved": pagerduty.key_saved()},
        _pd_local(pagerduty.remove_key),
        lambda out: {"state": out.get("state")},
    )
