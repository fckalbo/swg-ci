"""Standalone mail-engine process: internal API for the sidecar (compose network only, token-protected)."""

from __future__ import annotations

import asyncio
import base64
import binascii
import hmac
import logging
import os
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Body, Depends, FastAPI, Header, HTTPException, Query, Response, status
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from .. import database
from . import chat, direct_alerts, inbound, outbound, pagerduty_page, snmp, sync_graph
from . import settings as mail_settings
from ..validation_errors import register_validation_error_handler

logger = logging.getLogger(__name__)


def _expected_token() -> str:
    return (os.getenv("MAIL_ENGINE_TOKEN") or "").strip()


async def require_token(x_swg_internal_token: str | None = Header(default=None, alias="X-SWG-Internal-Token")) -> None:
    expected = _expected_token()
    if not expected:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "MAIL_ENGINE_TOKEN not configured")
    if not hmac.compare_digest((x_swg_internal_token or "").strip(), expected):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid internal token")


# W6F-LABA-ALERTS round 2: how long the start waits for MongoDB before serving anyway, and how
# often it tries again. The direct Alertmanager path (MongoDBDown) needs no database.
MONGO_FIRST_TRY_SECONDS = 5.0
MONGO_RETRY_SECONDS = 15.0


async def _start_with_mongo(tasks: list[asyncio.Task]) -> None:
    """Connect to MongoDB (retrying until it answers), then the parts of the start that need it."""
    tries = 0
    while True:
        try:
            if tries == 0 or database.mongo_client is None:
                await database.init_mongo_worker()
            else:
                await database.mongo_client.admin.command("ping")  # the client reconnects by itself
            await outbound.ensure_indexes()
            break
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            tries += 1
            logger.warning("MongoDB not answering (%s); mail engine tries again in %.0f s (attempt %d)",
                           type(exc).__name__, MONGO_RETRY_SECONDS, tries)
            await asyncio.sleep(MONGO_RETRY_SECONDS)
    try:
        # W6F-LABA-ALERTS (LABA-02): refresh the chat channel copy MongoDBDown is posted from.
        await chat.load()
    except Exception:  # noqa: BLE001
        logger.warning("chat channel copy not refreshed at start", exc_info=True)
    tasks.extend(inbound.start(asyncio.create_task))
    logger.info("mail-engine started (outbound on; inbound %s)", "on" if tasks else "off")


def _log_late_start_failure(task: asyncio.Task) -> None:
    if not task.cancelled() and task.exception() is not None:
        logger.error("mail engine start failed after MongoDB answered", exc_info=task.exception())


@asynccontextmanager
async def lifespan(_app: FastAPI):
    mail_settings._fernet()  # create the appliance key on first start, fail loud if the volume is read-only
    # W6F-LABA-ALERTS round 2 (review P3): with MongoDB down (power loss, full disk) the engine used
    # to crash here, so MongoDBDown could not reach chat. When MongoDB has not answered within
    # MONGO_FIRST_TRY_SECONDS it now serves anyway and keeps trying in the background.
    tasks: list[asyncio.Task] = []
    starter = asyncio.create_task(_start_with_mongo(tasks), name="mail_engine_mongo_start")
    done, _ = await asyncio.wait({starter}, timeout=MONGO_FIRST_TRY_SECONDS)
    if starter in done:
        starter.result()  # a start failure other than MongoDB itself stays loud, as before
    else:
        logger.warning("mail engine serving without MongoDB: only the direct Alertmanager path works until it answers")
        starter.add_done_callback(_log_late_start_failure)
    yield
    starter.cancel()
    for t in tasks:
        t.cancel()
    if database.mongo_client is not None:
        database.mongo_client.close()


app = FastAPI(title="swg-mail-engine", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
register_validation_error_handler(app)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "role": "mail-engine"}


@app.get("/ready")
async def ready() -> Response:
    if database.mongo_client is None:
        return JSONResponse({"ready": False, "reason": "mongo"}, status_code=503)
    try:
        await database.mongo_client.admin.command("ping")
    except Exception:
        return JSONResponse({"ready": False, "reason": "mongo_error"}, status_code=503)
    s = await mail_settings.load()
    ib = inbound.status()
    if ib.get("enabled") and ib.get("error"):
        return JSONResponse({"ready": False, "reason": "inbound", "inbound": ib}, status_code=503)
    return JSONResponse({
        "ready": True, "role": "mail-engine",
        "outbound_configured": bool(s.get("host") and s.get("from_addr")),
        "last": outbound.last_status(),
        "inbound": inbound.status(),
    })


@app.get("/metrics")
async def metrics() -> Response:
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/v1/settings", dependencies=[Depends(require_token)])
async def get_settings() -> dict[str, Any]:
    return mail_settings.public_view(await mail_settings.load())


@app.put("/v1/settings", dependencies=[Depends(require_token)])
async def put_settings(body: dict = Body(...), x_swg_actor: str = Header(default="", alias="X-SWG-Actor")) -> dict[str, Any]:
    try:
        clean = mail_settings.validate(body)
        if outbound.login_without_tls(clean["security"], clean["username"], body.get("password")):
            # W9-5 §5.1: no password in clear. A lab relay keeps "none" without a login.
            raise ValueError(
                "security none cannot carry a login (user name or password): choose STARTTLS or SSL, "
                "or remove the login"
            )
        return await mail_settings.save(body, actor=x_swg_actor[:120] or "admin")
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc


@app.post("/v1/test", dependencies=[Depends(require_token)])
async def send_test(body: dict = Body(...)) -> dict[str, Any]:
    to = str(body.get("to") or "").strip()
    return await outbound.send(
        to=[to], kind="test", subject="[Amastan] Test email",
        text=(
            "This is a test email from your Amastan appliance.\n\n"
            "If you can read this, notification and report emails will reach you.\n"
        ),
    )


@app.post("/v1/send", dependencies=[Depends(require_token)])
async def send_mail(body: dict = Body(...)) -> dict[str, Any]:
    to = body.get("to") or []
    if isinstance(to, str):
        to = [to]
    subject, text = str(body.get("subject") or ""), str(body.get("text") or "")
    if not subject or not text:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "subject and text are required")
    attachments = []
    for att in body.get("attachments") or []:
        try:
            attachments.append({
                "filename": str(att.get("filename") or "attachment"),
                "content_type": str(att.get("content_type") or "application/octet-stream"),
                "data": base64.b64decode(str(att.get("data_b64") or ""), validate=True),
            })
        except (binascii.Error, AttributeError) as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "attachment data_b64 is not valid base64") from exc
    return await outbound.send(
        to=list(to), subject=subject, text=text, html=body.get("html") or None,
        kind=str(body.get("kind") or "notification")[:40], idempotency_key=body.get("idempotency_key") or None,
        attachments=attachments or None,
    )


@app.get("/v1/deliveries", dependencies=[Depends(require_token)])
async def deliveries(limit: int = Query(50, ge=1, le=200)) -> dict[str, Any]:
    return {"items": await outbound.recent(limit)}


@app.get("/v1/chat", dependencies=[Depends(require_token)])
async def chat_channels() -> dict[str, Any]:
    return await chat.public()


@app.post("/v1/chat", dependencies=[Depends(require_token)])
async def chat_add(body: dict = Body(...), x_swg_actor: str = Header(default="", alias="X-SWG-Actor")) -> dict[str, Any]:
    """W9-5: one channel from its form (``type`` + fields), or an old-style ``{url}``; same check."""
    try:
        return await chat.add_channel(dict(body), actor=x_swg_actor[:120] or "admin")
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc


@app.post("/v1/chat/preview", dependencies=[Depends(require_token)])
async def chat_preview(body: dict = Body(...)) -> dict[str, Any]:
    """W9-5 §3: what a channel of this type receives, rendered by the function that sends."""
    try:
        return chat.preview(str(body.get("type") or ""), body.get("include_names") is True)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc


@app.put("/v1/chat/{index}", dependencies=[Depends(require_token)])
async def chat_replace(index: int, body: dict = Body(...),
                       x_swg_actor: str = Header(default="", alias="X-SWG-Actor")) -> dict[str, Any]:
    """W9-5b (CTO Q1): a new link for one channel (``id`` + form), through the add path's checks."""
    try:
        return await chat.replace_channel(index, dict(body), actor=x_swg_actor[:120] or "admin")
    except chat.ChannelNotFound as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    except chat.ChannelMoved as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc


@app.put("/v1/chat/{index}/privacy", dependencies=[Depends(require_token)])
async def chat_privacy(index: int, body: dict = Body(...),
                       x_swg_actor: str = Header(default="", alias="X-SWG-Actor")) -> dict[str, Any]:
    include = body.get("include_names")
    if not isinstance(include, bool):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "include_names must be true or false")
    try:
        return await chat.set_privacy(index, include, actor=x_swg_actor[:120] or "admin")
    except ValueError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc


@app.post("/v1/chat/{index}/test", dependencies=[Depends(require_token)])
async def chat_test_one(index: int) -> dict[str, Any]:
    """W9-5 §4: the test message to this channel only; the result is kept as its last-sent / last-error."""
    try:
        return await chat.test_channel(index)
    except ValueError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc


@app.delete("/v1/chat/{index}", dependencies=[Depends(require_token)])
async def chat_remove(index: int, x_swg_actor: str = Header(default="", alias="X-SWG-Actor")) -> dict[str, Any]:
    try:
        return await chat.remove(index, actor=x_swg_actor[:120] or "admin")
    except ValueError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc


@app.post("/v1/notify", dependencies=[Depends(require_token)])
async def chat_notify(body: dict = Body(...)) -> dict[str, Any]:
    title, text = str(body.get("title") or ""), str(body.get("body") or "")
    if not title:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "title is required")
    return await chat.notify(
        title=title,
        body=text,
        idempotency_key=body.get("idempotency_key") or None,
        severity=str(body.get("severity") or "") or None,
        state=str(body.get("state") or "") or None,
        people=body.get("people") if isinstance(body.get("people"), dict) else None,
    )


async def require_alertmanager_token(authorization: str | None = Header(default=None)) -> None:
    """Alertmanager's webhook sends the engine token as ``Authorization: Bearer`` (credentials_file)."""
    expected = _expected_token()
    if not expected:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "MAIL_ENGINE_TOKEN not configured")
    scheme, _, given = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not hmac.compare_digest(given.strip(), expected):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid internal token")


@app.post("/v1/alertmanager", dependencies=[Depends(require_alertmanager_token)])
async def alertmanager_direct(body: dict = Body(...)) -> Response:
    """W6F-LABA-ALERTS (LABA-02): delivery="direct" alerts (MongoDBDown) to chat, no database needed."""
    code, out = await direct_alerts.deliver(body)
    return JSONResponse(out, status_code=code)


@app.post("/v1/pagerduty/test", dependencies=[Depends(require_token)])
async def pagerduty_test() -> dict[str, Any]:
    """W9-5b (CTO Q3): one PagerDuty test page with the key Alertmanager reads (never from the request)."""
    try:
        return await pagerduty_page.send_test()
    except pagerduty_page.NotReady as exc:
        raise HTTPException(status.HTTP_409_CONFLICT,
                            {"state": exc.code, "message": pagerduty_page.NOT_READY[exc.code]}) from exc


@app.get("/v1/snmp", dependencies=[Depends(require_token)])
async def snmp_get() -> dict[str, Any]:
    return snmp.public(await snmp.load())


@app.put("/v1/snmp", dependencies=[Depends(require_token)])
async def snmp_put(body: dict = Body(...), x_swg_actor: str = Header(default="", alias="X-SWG-Actor")) -> dict[str, Any]:
    try:
        return await snmp.save(body, actor=x_swg_actor[:120] or "admin")
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc


@app.post("/v1/snmp/trap", dependencies=[Depends(require_token)])
async def snmp_trap(body: dict = Body(...)) -> dict[str, Any]:
    return await snmp.trap(
        title=str(body.get("title") or "Amastan alert"), severity=str(body.get("severity") or "critical"),
        category=str(body.get("category") or "system"), key=str(body.get("key") or ""),
        state=str(body.get("state") or "open"), idempotency_key=body.get("idempotency_key") or None,
        force=bool(body.get("test")),
    )


@app.get("/v1/sync/graph", dependencies=[Depends(require_token)])
async def graph_get() -> dict[str, Any]:
    out = sync_graph.public(await sync_graph.load())
    out["inbound_enabled"] = inbound.enabled()
    return out


@app.put("/v1/sync/graph", dependencies=[Depends(require_token)])
async def graph_put(body: dict = Body(...), x_swg_actor: str = Header(default="", alias="X-SWG-Actor")) -> dict[str, Any]:
    try:
        return await sync_graph.save(body, actor=x_swg_actor[:120] or "admin")
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc


@app.post("/v1/sync/graph/test", dependencies=[Depends(require_token)])
async def graph_test() -> dict[str, Any]:
    return await sync_graph.test_connection()


@app.post("/v1/sync/graph/run", dependencies=[Depends(require_token)])
async def graph_run() -> dict[str, Any]:
    if not inbound.enabled():
        raise HTTPException(status.HTTP_409_CONFLICT, "inbound mail is off (FF_MAIL_ENGINE_INBOUND)")
    return await sync_graph.run_once()
