#!/usr/bin/env python3
"""Download edge phishing BERT weights into models/edge_ai/1/model_files for Triton."""

from __future__ import annotations

import os

from transformers import AutoModelForSequenceClassification, AutoTokenizer

MODEL_ID = os.getenv("SWG_EDGE_MODEL_ID", "ealvaradob/bert-finetuned-phishing")
SAVE_PATH = os.getenv(
    "SWG_EDGE_MODEL_PATH",
    os.path.join(os.path.dirname(__file__), "../../models/edge_ai/1/model_files"),
)


def main() -> None:
    save_path = os.path.abspath(SAVE_PATH)
    os.makedirs(save_path, exist_ok=True)
    print(f"Downloading {MODEL_ID} -> {save_path}")
    tokenizer = AutoTokenizer.from_pretrained(MODEL_ID)
    model = AutoModelForSequenceClassification.from_pretrained(MODEL_ID, num_labels=2)
    tokenizer.save_pretrained(save_path)
    model.save_pretrained(save_path)
    print("OK: edge_ai model_files ready")


if __name__ == "__main__":
    main()
