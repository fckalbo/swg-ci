"""Standalone DLP worker process (Phase A): tap + job stream consumers + Redis-aware /ready."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Response
from fastapi.responses import JSONResponse

from . import config, database
from .async_runtime import cancel_tracked_tasks, create_tracked_task
from .workers.dlp_tap_worker import dlp_tap_stream_worker, start_dlp_tap_worker_background
from .validation_errors import register_validation_error_handler
from .workers.dlp_worker import dlp_worker, start_dlp_worker_background

logger = logging.getLogger(__name__)


async def _tap_stream_xlen() -> int | None:
    if database.redis_client is None:
        return None
    try:
        return int(await database.redis_client.xlen(config.DLP_TAP_STREAM_NAME))
    except Exception:
        logger.warning("tap stream XLEN failed", exc_info=True)
        return None


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await database.init_redis()
    database.reset_shutdown_signal()
    await database.init_mongo_worker()
    if not config.DLP_ENABLED:
        logger.warning("DLP_ENABLED=0 on dlp-worker; idle")
    else:
        await start_dlp_worker_background()
        create_tracked_task(dlp_worker(), name="dlp_worker")
        if config.DLP_TAP_REDIS_STREAM:
            await start_dlp_tap_worker_background()
            create_tracked_task(dlp_tap_stream_worker(), name="dlp_tap_worker")
        logger.info(
            "dlp-worker started (tap_stream=%s maxlen=%s ready_max_xlen=%s)",
            config.DLP_TAP_REDIS_STREAM,
            config.DLP_TAP_STREAM_MAXLEN,
            config.DLP_TAP_READY_MAX_XLEN,
        )
    yield
    if database.shutdown_event is not None:
        database.shutdown_event.set()
    await cancel_tracked_tasks()
    if database.redis_client is not None:
        await database.redis_client.aclose()
    if database.mongo_client is not None:
        database.mongo_client.close()
    logger.info("dlp-worker shut down")


# F-069: no /docs, /redoc or /openapi.json in production or on the appliance (as sidecar main).
_DOCS_OFF = config.ENVIRONMENT in ("production", "prod") or config.SWG_APPLIANCE_MODE
app = FastAPI(
    title="swg-dlp-worker",
    lifespan=lifespan,
    **({"docs_url": None, "redoc_url": None, "openapi_url": None} if _DOCS_OFF else {}),
)
register_validation_error_handler(app)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "role": "dlp-worker"}


@app.get("/ready")
async def ready() -> Response:
    """Ready only if Redis is up and tap stream is not past backpressure threshold."""
    if database.redis_client is None:
        return JSONResponse({"ready": False, "reason": "redis_unavailable"}, status_code=503)
    try:
        pong = await database.redis_client.ping()
        if not pong:
            return JSONResponse({"ready": False, "reason": "redis_ping_failed"}, status_code=503)
    except Exception as exc:
        return JSONResponse(
            {"ready": False, "reason": "redis_error", "detail": type(exc).__name__},
            status_code=503,
        )

    xlen = await _tap_stream_xlen()
    if xlen is None and config.DLP_TAP_REDIS_STREAM:
        return JSONResponse({"ready": False, "reason": "tap_xlen_unavailable"}, status_code=503)
    if xlen is not None and xlen > config.DLP_TAP_READY_MAX_XLEN:
        return JSONResponse(
            {
                "ready": False,
                "reason": "tap_stream_backpressure",
                "xlen": xlen,
                "max": config.DLP_TAP_READY_MAX_XLEN,
            },
            status_code=503,
        )
    return JSONResponse(
        {
            "ready": True,
            "role": "dlp-worker",
            "tap_xlen": xlen,
            "tap_maxlen": config.DLP_TAP_STREAM_MAXLEN,
        }
    )
