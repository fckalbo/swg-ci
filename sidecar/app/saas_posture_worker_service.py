"""Standalone SaaS Data Posture worker: Redis stream consumer + /ready."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Response
from fastapi.responses import JSONResponse

from . import config, database
from .async_runtime import cancel_tracked_tasks, create_tracked_task
from .saas_posture import queue
from .saas_posture.worker import posture_worker_loop
from .validation_errors import register_validation_error_handler

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await database.init_redis()
    database.reset_shutdown_signal()
    await database.init_mongo_worker()
    if not getattr(config, "FF_SAAS_POSTURE", False):
        logger.warning("FF_SAAS_POSTURE=0 on posture-worker; idle")
    else:
        await queue.ensure_group()
        create_tracked_task(posture_worker_loop(), name="saas_posture_worker")
        logger.info(
            "posture-worker started stream=%s group=%s",
            queue.stream_name(),
            queue.consumer_group(),
        )
    yield
    if database.shutdown_event is not None:
        database.shutdown_event.set()
    await cancel_tracked_tasks()
    if database.redis_client is not None:
        await database.redis_client.aclose()
    if database.mongo_client is not None:
        database.mongo_client.close()
    logger.info("posture-worker shut down")


# F-069: no /docs, /redoc or /openapi.json in production or on the appliance (as sidecar main).
_DOCS_OFF = config.ENVIRONMENT in ("production", "prod") or config.SWG_APPLIANCE_MODE
app = FastAPI(
    title="swg-saas-posture-worker",
    lifespan=lifespan,
    **({"docs_url": None, "redoc_url": None, "openapi_url": None} if _DOCS_OFF else {}),
)
register_validation_error_handler(app)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "role": "saas-posture-worker"}


@app.get("/ready")
async def ready() -> Response:
    if database.redis_client is None:
        return JSONResponse({"ready": False, "reason": "redis_unavailable"}, status_code=503)
    try:
        if not await database.redis_client.ping():
            return JSONResponse({"ready": False, "reason": "redis_ping_failed"}, status_code=503)
    except Exception as exc:
        return JSONResponse(
            {"ready": False, "reason": "redis_error", "detail": type(exc).__name__},
            status_code=503,
        )
    xlen = await queue.stream_xlen()
    max_xlen = int(getattr(config, "SAAS_POSTURE_READY_MAX_XLEN", 8000) or 8000)
    if xlen is not None and xlen > max_xlen:
        return JSONResponse(
            {
                "ready": False,
                "reason": "posture_stream_backpressure",
                "xlen": xlen,
                "max": max_xlen,
            },
            status_code=503,
        )
    return JSONResponse(
        {
            "ready": True,
            "role": "saas-posture-worker",
            "ff_saas_posture": bool(getattr(config, "FF_SAAS_POSTURE", False)),
            "stream_xlen": xlen,
            "honesty": "Read-only M365 posture scan worker — not full SaaS API CASB",
        }
    )
