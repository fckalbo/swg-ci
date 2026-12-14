"""Documented laptop paths for retraining. Never search secret folders."""
from __future__ import annotations

import os
from pathlib import Path

# Laptop clone (git-ignored workspace lives here even when code is in a worktree).
LAPTOP_REPO = Path(
    os.environ.get(
        "AMASTAN_LAPTOP_REPO",
        "/home/odinzero/Documents/rest/swgProject",
    )
).resolve()

WORKSPACE = Path(
    os.environ.get("AMASTAN_AI_WORKSPACE", str(LAPTOP_REPO / "ai-lite-workspace"))
).resolve()

RUN_ID = os.environ.get("AMASTAN_AI_RUN_ID", "retrain-2026-11-10")
RUN_DIR = WORKSPACE / RUN_ID

HF_DIR = WORKSPACE / "hf"
CORPORA = WORKSPACE / "bench" / "corpora"
CORPORA_RAW = CORPORA / "raw"
WEIGHTS_TODAY = WORKSPACE / "weights"
ONNX_TODAY = WORKSPACE / "onnx"
STAGED_TODAY = LAPTOP_REPO / "var" / "ai-lite-weights"

DISTILBERT = HF_DIR / "distilbert__distilbert-base-uncased"
DEBERTA_V3 = HF_DIR / "microsoft__deberta-v3-base"
PHISH_DATASET = HF_DIR / "ealvaradob__phishing-dataset"

URLS_JSON = PHISH_DATASET / "urls.json"
WEBS_JSON = PHISH_DATASET / "webs.json"
TEXTS_JSON = PHISH_DATASET / "texts.json"

TRANCO_TOP1M = CORPORA_RAW / "top-1m.csv"
TRANCO_GOOD_2000 = CORPORA / "tranco-good-2000.txt"
TRANCO_LONGTAIL_1000 = CORPORA / "tranco-longtail-1000.txt"
PHISHING_PRIMARY = CORPORA / "phishing-primary.txt"
OPENPHISH_SNAP = CORPORA_RAW / "openphish-feed.txt"
PHISHTANK_GZ = CORPORA_RAW / "phishtank.csv.gz"
PAGE_TEXTS_CACHE = WORKSPACE / "bench" / "page_texts_200.json"

EDGE_TODAY_ONNX = ONNX_TODAY / "edge_ai" / "edge_ai_int8_selective_keep3_L128.onnx"
EDGE_TODAY_FP32 = ONNX_TODAY / "edge_ai" / "edge_ai_fp32_L128.onnx"
EDGE_TODAY_TOK = ONNX_TODAY / "edge_ai" / "tokenizer"
EDGE_TODAY_PT = WEIGHTS_TODAY / "edge_ai" / "model_files"
HEAVY_TODAY_ONNX = ONNX_TODAY / "heavy_ai" / "heavy_ai_int8_L128.onnx"
HEAVY_TODAY_TOK = ONNX_TODAY / "heavy_ai" / "tokenizer"
HEAVY_TODAY_PT = WEIGHTS_TODAY / "heavy_ai" / "model_files"

# Public feeds (fetch at run time; not secrets).
OPENPHISH_URL = "https://openphish.com/feed.txt"
PHISHUNT_URL = "https://phishunt.io/feed.txt"
TRANCO_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"


def require_file(path: Path, why: str) -> Path:
    if not path.is_file():
        raise FileNotFoundError(f"missing required {why}: {path}")
    return path


def require_dir(path: Path, why: str) -> Path:
    if not path.is_dir():
        raise FileNotFoundError(f"missing required {why}: {path}")
    return path


def run_subdir(*parts: str) -> Path:
    d = RUN_DIR.joinpath(*parts)
    d.mkdir(parents=True, exist_ok=True)
    return d
