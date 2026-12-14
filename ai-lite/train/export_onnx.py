"""Export a saved HF checkpoint to ONNX fp32 + dynamic INT8 (ai-lite input names)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import torch
from onnxruntime.quantization import QuantType, quantize_dynamic
from transformers import AutoModelForSequenceClassification, AutoTokenizer


class _Wrapper(torch.nn.Module):
    def __init__(self, model) -> None:
        super().__init__()
        self.model = model

    def forward(self, input_ids, attention_mask):
        return self.model(input_ids=input_ids, attention_mask=attention_mask).logits


def export_checkpoint(ckpt: Path, dest: Path, *, max_length: int, dummy: str) -> dict:
    dest.mkdir(parents=True, exist_ok=True)
    try:
        tok = AutoTokenizer.from_pretrained(str(ckpt), use_fast=True)
    except Exception:
        tok = AutoTokenizer.from_pretrained(str(ckpt), use_fast=False)
    model = AutoModelForSequenceClassification.from_pretrained(str(ckpt), num_labels=2)
    model.eval()
    wrapped = _Wrapper(model)
    enc = tok(
        dummy,
        return_tensors="pt",
        truncation=True,
        max_length=max_length,
        padding="max_length",
    )
    fp32 = dest / "model_fp32.onnx"
    torch.onnx.export(
        wrapped,
        (enc["input_ids"], enc["attention_mask"]),
        str(fp32),
        input_names=["input_ids", "attention_mask"],
        output_names=["logits"],
        dynamic_axes={
            "input_ids": {0: "batch"},
            "attention_mask": {0: "batch"},
            "logits": {0: "batch"},
        },
        opset_version=17,
        dynamo=False,
    )
    int8 = dest / "model.onnx"
    quantize_dynamic(model_input=str(fp32), model_output=str(int8), weight_type=QuantType.QInt8)
    tok.save_pretrained(str(dest / "tokenizer"))
    meta = {
        "ckpt": str(ckpt),
        "fp32": str(fp32),
        "fp32_bytes": fp32.stat().st_size,
        "int8": str(int8),
        "int8_bytes": int8.stat().st_size,
        "max_length": max_length,
    }
    (dest / "export_meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    return meta


def main() -> int:
    from . import paths

    ap = argparse.ArgumentParser()
    ap.add_argument("--which", choices=("url", "page"), required=True)
    args = ap.parse_args()
    if args.which == "url":
        ckpt = paths.RUN_DIR / "ckpts" / "url"
        dest = paths.run_subdir("onnx", "edge_ai")
        max_length = 128
        dummy = "example.com/login"
    else:
        ckpt = paths.RUN_DIR / "ckpts" / "page"
        dest = paths.run_subdir("onnx", "heavy_ai")
        max_length = 256
        dummy = "TITLE: login\nFORMS: password=1 login=1 n_forms=1 n_iframes=0 email_input=1\nBODY: sign in"
    if not ckpt.is_dir():
        print(f"missing checkpoint {ckpt}")
        return 2
    print(json.dumps(export_checkpoint(ckpt, dest, max_length=max_length, dummy=dummy), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
