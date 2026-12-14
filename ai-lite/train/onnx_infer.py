"""Score texts with an ONNX sequence classifier (logits → phishing softmax)."""
from __future__ import annotations

from pathlib import Path

import numpy as np
import onnxruntime as ort
from transformers import AutoTokenizer


def _softmax_phish(logits: np.ndarray) -> float:
    x = np.asarray(logits, dtype=np.float64).reshape(-1)
    e = np.exp(x - x.max())
    return float((e / e.sum())[-1] if x.size == 1 else (e / e.sum())[1])


class OnnxClassifier:
    def __init__(self, onnx_path: Path, tok_dir: Path, max_length: int, intra_threads: int = 4) -> None:
        so = ort.SessionOptions()
        so.intra_op_num_threads = intra_threads
        so.inter_op_num_threads = 1
        so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self.sess = ort.InferenceSession(str(onnx_path), so, providers=["CPUExecutionProvider"])
        try:
            self.tok = AutoTokenizer.from_pretrained(str(tok_dir), use_fast=True)
        except Exception:
            self.tok = AutoTokenizer.from_pretrained(str(tok_dir), use_fast=False)
        self.max_length = max_length
        self.onnx_path = onnx_path

    def score(self, text: str) -> float:
        enc = self.tok(
            text,
            return_tensors="np",
            truncation=True,
            max_length=self.max_length,
            padding="max_length",
        )
        feeds = {
            "input_ids": enc["input_ids"].astype(np.int64),
            "attention_mask": enc["attention_mask"].astype(np.int64),
        }
        logits = self.sess.run(None, feeds)[0][0]
        return _softmax_phish(logits)

    def scores(self, texts: list[str]) -> list[float]:
        return [self.score(t) for t in texts]
