"""Edge AI classifier — Unix socket IPC for sidecar DLP stream spool (Phase 2 integration)."""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

logger = logging.getLogger(__name__)

SOCKET_PATH = Path(os.getenv("SWG_AI_CLASSIFIER_SOCKET", "/run/ai-swg/ai-classifier.sock"))
SPOOL_DIR = Path(os.getenv("SWG_AI_SPOOL_DIR", "/run/ai-swg/spool"))
INFER_TIMEOUT_MS = int(os.getenv("SWG_AI_INFER_TIMEOUT_MS", "800"))

# Lightweight heuristics until GPU model weights are wired (mirrors pilot regex signatures).
_PAN_HINT = re.compile(r"\b4111111111111111\b")
_PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |OPENSSH )?PRIVATE KEY-----")


def _resolve_spool_file(file_path: str) -> Path:
    candidate = Path(file_path).resolve()
    root = SPOOL_DIR.resolve()
    if root not in candidate.parents and candidate != root:
        raise ValueError("file_path outside spool directory")
    if not candidate.is_file():
        raise FileNotFoundError(f"spool file missing: {candidate}")
    return candidate


def _heuristic_scan(data: bytes) -> tuple[str, str | None, float]:
    text = data.decode("utf-8", errors="ignore")
    if _PAN_HINT.search(text) or _PRIVATE_KEY.search(text):
        return "blocked", "dlp_violation", 0.98
    return "allowed", None, 0.05


async def health(_request: Request) -> JSONResponse:
    return JSONResponse(
        {
            "status": "ok",
            "service": "swg-ai-classifier",
            "socket": str(SOCKET_PATH),
            "spool_dir": str(SPOOL_DIR),
            "cuda_visible": os.getenv("NVIDIA_VISIBLE_DEVICES", ""),
            "infer_timeout_ms": INFER_TIMEOUT_MS,
        }
    )


async def scan_task(request: Request) -> JSONResponse:
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"status": "error", "reason": "invalid_json"}, status_code=400)

    if body.get("task") != "scan":
        return JSONResponse({"status": "error", "reason": "unknown_task"}, status_code=400)

    file_path = body.get("file_path")
    if not file_path or not isinstance(file_path, str):
        return JSONResponse({"status": "error", "reason": "missing_file_path"}, status_code=400)

    try:
        spool_file = _resolve_spool_file(file_path)
        payload = spool_file.read_bytes()
    except FileNotFoundError as exc:
        return JSONResponse({"status": "error", "reason": str(exc)}, status_code=404)
    except ValueError as exc:
        return JSONResponse({"status": "error", "reason": str(exc)}, status_code=400)
    except OSError as exc:
        logger.exception("AI spool read failed path=%s", file_path)
        return JSONResponse({"status": "error", "reason": str(exc)}, status_code=500)

    status, reason, score = _heuristic_scan(payload)
    response: dict[str, object] = {
        "status": status,
        "score": score,
        "tenant_id": body.get("tenant_id"),
        "correlation_id": body.get("correlation_id"),
        "bytes_scanned": len(payload),
    }
    if reason:
        response["reason"] = reason
    return JSONResponse(response)


app = Starlette(routes=[Route("/health", health), Route("/v1/scan", scan_task, methods=["POST"])])


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    SPOOL_DIR.mkdir(parents=True, exist_ok=True)
    SOCKET_PATH.parent.mkdir(parents=True, exist_ok=True)
    if SOCKET_PATH.exists():
        SOCKET_PATH.unlink()
    logger.info("Starting AI classifier on uds://%s", SOCKET_PATH)
    uvicorn.run(app, uds=str(SOCKET_PATH), log_level="info")
