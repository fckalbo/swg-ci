"""Standalone dlp-engine process (Phase B): frozen internal scan/decide/policy API."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Response
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from . import config, database
from .dlp.engine_auth import validate_internal_token
from .dlp.engine_routes import router as engine_router
from .validation_errors import register_validation_error_handler

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    validate_internal_token(config.DLP_ENGINE_INTERNAL_TOKEN)
    await database.init_redis()
    await database.init_mongo_worker()
    logger.info(
        "dlp-engine started (classify_proxy_hold=%s engine_url_client_default_off)",
        not getattr(config, "DLP_ENGINE_CLASSIFY", False),
    )
    yield
    if database.redis_client is not None:
        await database.redis_client.aclose()
    if database.mongo_client is not None:
        database.mongo_client.close()
    logger.info("dlp-engine shut down")


# F-069: no /docs, /redoc or /openapi.json in production or on the appliance (as sidecar main).
_DOCS_OFF = config.ENVIRONMENT in ("production", "prod") or config.SWG_APPLIANCE_MODE
app = FastAPI(
    title="swg-dlp-engine",
    lifespan=lifespan,
    **({"docs_url": None, "redoc_url": None, "openapi_url": None} if _DOCS_OFF else {}),
)
register_validation_error_handler(app)
app.include_router(engine_router)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "role": "dlp-engine"}


@app.get("/ready")
async def ready() -> Response:
    if database.redis_client is None or database.mongo_client is None:
        return JSONResponse({"ready": False, "reason": "deps"}, status_code=503)
    try:
        if not await database.redis_client.ping():
            return JSONResponse({"ready": False, "reason": "redis"}, status_code=503)
    except Exception:
        return JSONResponse({"ready": False, "reason": "redis_error"}, status_code=503)
    return JSONResponse({"ready": True, "role": "dlp-engine"})


@app.get("/metrics")
async def metrics() -> Response:
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/internal/v1/classify-proxy-status")
async def classify_proxy_status() -> dict[str, Any]:
    """W2-02: hot-path classify proxy remains rejected until measured."""
    enabled = bool(getattr(config, "DLP_ENGINE_CLASSIFY", False))
    return {
        "classify_proxy_enabled": enabled,
        "hold_line": "Do not route /classify/fast through dlp-engine until measured",
        "rejected_unless_measured": not enabled,
    }
