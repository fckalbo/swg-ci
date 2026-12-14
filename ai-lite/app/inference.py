"""ONNX Runtime sessions for edge_ai (keep3) and heavy_ai (INT8)."""
from __future__ import annotations

import os
import threading
from pathlib import Path

import numpy as np

WEIGHTS_ROOT = Path(os.environ.get("AI_LITE_WEIGHTS", "/models"))
# DistilBERT URL = 128; DeBERTa page fp32 = 256. Do not use one length for both.
MAX_LENGTH_EDGE = int(os.environ.get("AI_LITE_MAX_LENGTH_EDGE", os.environ.get("AI_LITE_MAX_LENGTH", "128")))
MAX_LENGTH_HEAVY = int(os.environ.get("AI_LITE_MAX_LENGTH_HEAVY", "256"))
ORT_THREADS = int(os.environ.get("AI_LITE_ORT_THREADS", "4"))
_MAX_LENGTH = {"edge_ai": MAX_LENGTH_EDGE, "heavy_ai": MAX_LENGTH_HEAVY}

_MODELS = ("edge_ai", "heavy_ai")
_lock = threading.Lock()
_ready: dict[str, bool] = {m: False for m in _MODELS}
_sessions: dict[str, object] = {}
_tokenizers: dict[str, object] = {}


def _model_dir(name: str) -> Path:
    return WEIGHTS_ROOT / name


def _onnx_path(name: str) -> Path:
    d = _model_dir(name)
    for cand in (d / "model.onnx", d / f"{name}.onnx"):
        if cand.is_file():
            return cand
    raise FileNotFoundError(f"no ONNX under {d} (expected model.onnx)")


def _make_session(path: Path):
    import onnxruntime as ort

    so = ort.SessionOptions()
    so.intra_op_num_threads = ORT_THREADS
    so.inter_op_num_threads = 1
    so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    return ort.InferenceSession(str(path), so, providers=["CPUExecutionProvider"])


def load_models() -> dict[str, str]:
    """Load both models from the weights mount. Returns status map."""
    from transformers import AutoTokenizer

    status: dict[str, str] = {}
    with _lock:
        for name in _MODELS:
            try:
                onnx = _onnx_path(name)
                tok_dir = _model_dir(name) / "tokenizer"
                if not tok_dir.is_dir():
                    raise FileNotFoundError(f"missing tokenizer at {tok_dir}")
                _sessions[name] = _make_session(onnx)
                _tokenizers[name] = AutoTokenizer.from_pretrained(str(tok_dir))
                _ready[name] = True
                status[name] = "READY"
            except Exception as exc:  # noqa: BLE001 — surface path errors to health
                _ready[name] = False
                status[name] = f"UNAVAILABLE: {exc}"
    return status


def model_ready(name: str) -> bool:
    return bool(_ready.get(name))


def all_ready() -> bool:
    return all(_ready.values())


def list_models() -> list[dict[str, str]]:
    return [{"name": m, "state": "READY" if _ready[m] else "UNAVAILABLE"} for m in _MODELS]


def _softmax_phish(logits: np.ndarray) -> float:
    x = np.asarray(logits, dtype=np.float64).reshape(-1)
    e = np.exp(x - x.max())
    return float((e / e.sum())[1])


def score(name: str, text: str) -> float:
    if not _ready.get(name):
        raise RuntimeError(f"model {name} not ready")
    tok = _tokenizers[name]
    sess = _sessions[name]
    enc = tok(
        text,
        return_tensors="np",
        truncation=True,
        max_length=_MAX_LENGTH.get(name, MAX_LENGTH_EDGE),
        padding="max_length",
    )
    feeds = {
        "input_ids": enc["input_ids"].astype(np.int64),
        "attention_mask": enc["attention_mask"].astype(np.int64),
    }
    logits = sess.run(None, feeds)[0][0]
    return _softmax_phish(logits)
