"""Triton HTTP v2 subset for classifier_ml.call_triton (edge_ai / heavy_ai)."""
from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import inference

app = FastAPI(title="amastan-ai-lite", version="1.0.0")
# W6F AI-WEIGHTS R3e: the 429 body of a busy page model carries this marker; the sidecar counts only such a
# 429 as capacity (ai_busy). Keep it equal to sidecar classifier_ml.AI_BUSY.
BUSY_REASON = "ai_busy"


class InferInput(BaseModel):
    name: str
    shape: list[int]
    datatype: str
    data: list[Any]


class InferRequest(BaseModel):
    inputs: list[InferInput] = Field(default_factory=list)


@app.on_event("startup")
def _startup() -> None:
    inference.load_models()


@app.get("/metrics")
def metrics() -> Response:
    """Minimal scrape target so Prometheus job `triton` stays up on lite."""
    lines = [
        "# HELP ai_lite_up 1 when both models are ready",
        "# TYPE ai_lite_up gauge",
        f"ai_lite_up {1 if inference.all_ready() else 0}",
        *inference.heavy_wait_metrics(),
    ]
    return Response("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")


@app.get("/v2/health/live")
def health_live() -> Response:
    return Response(status_code=200)


@app.get("/v2/health/ready")
def health_ready() -> Response:
    if not inference.all_ready():
        # W6F-AI-WEIGHTS: say which model and why (e.g. the page model takes 128 tokens, ai-lite sends 256).
        reasons = inference.not_ready_reasons()
        raise HTTPException(
            status_code=503,
            detail="models not ready: " + "; ".join(reasons.values()) if reasons else "models not ready",
        )
    return Response(status_code=200)


@app.get("/v2/models")
def models_index() -> list[dict[str, str]]:
    return inference.list_models()


@app.get("/v2/models/{model}/ready")
def model_ready(model: str) -> Response:
    if model not in ("edge_ai", "heavy_ai"):
        raise HTTPException(status_code=404, detail="unknown model")
    if not inference.model_ready(model):
        reason = inference.not_ready_reasons().get(model)
        raise HTTPException(status_code=503, detail=reason or f"{model} not ready")
    return Response(status_code=200)


@app.post("/v2/models/{model}/infer")
async def model_infer(model: str, body: InferRequest) -> dict[str, Any]:
    # W6F AI-WEIGHTS R3: async, so a page call waiting for a slot holds no threadpool thread (the URL
    # model would queue behind a burst of them); only the model run goes to the executor.
    if model not in ("edge_ai", "heavy_ai"):
        raise HTTPException(status_code=404, detail="unknown model")
    if not inference.model_ready(model):
        raise HTTPException(status_code=503, detail=f"{model} not ready")
    if not body.inputs:
        raise HTTPException(status_code=400, detail="inputs required")
    raw = body.inputs[0].data
    # Triton BYTES [[text]] or [text]
    text: str
    if isinstance(raw, list) and raw and isinstance(raw[0], list):
        cell = raw[0][0]
    elif isinstance(raw, list) and raw:
        cell = raw[0]
    else:
        raise HTTPException(status_code=400, detail="expected BYTES data")
    if isinstance(cell, (bytes, bytearray)):
        text = cell.decode("utf-8")
    else:
        text = str(cell)
    try:
        score = await inference.score_async(model, text)
    except inference.HeavyBusy as exc:
        # AI-LITE-PAGE-CONCURRENCY: no page-model slot in time. 429 with the reason: capacity, not a
        # failure (W6F AI-WEIGHTS R3). The sidecar counts it as ai_busy and stays fail-closed.
        return JSONResponse(status_code=429, content={"detail": str(exc), "reason": BUSY_REASON})
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return {
        "model_name": model,
        "outputs": [
            {
                "name": "output",
                "datatype": "FP32",
                "shape": [1, 1],
                "data": [score],
            }
        ],
    }
