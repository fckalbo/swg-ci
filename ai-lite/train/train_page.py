"""Train heavy_ai on fetched/archived page text (title + forms + body)."""
from __future__ import annotations

import argparse
import json
import sys

from . import paths
from .io_jsonl import load_jsonl
from .train_loop import train_classifier


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--epochs", type=int, default=3)
    ap.add_argument("--batch-size", type=int, default=4)
    ap.add_argument("--max-length", type=int, default=256)
    ap.add_argument("--lr", type=float, default=1e-5)
    args = ap.parse_args()

    data = paths.RUN_DIR / "data" / "page_splits.jsonl"
    if not data.is_file():
        print(f"missing {data} — run python -m train.dataset_build first", file=sys.stderr)
        return 2
    if not (paths.DEBERTA_V3 / "pytorch_model.bin").is_file():
        print(f"missing DeBERTa-v3 weights: {paths.DEBERTA_V3}", file=sys.stderr)
        return 2

    rows = load_jsonl(data)
    train_rows = [r for r in rows if r["split"] == "train" and r["kind"] == "page"]
    val_rows = [r for r in rows if r["split"] == "val" and r["kind"] == "page"]
    if len(train_rows) < 200:
        print(f"not enough page-train rows ({len(train_rows)})", file=sys.stderr)
        return 1
    tok_src = paths.DEBERTA_V3
    if not (tok_src / "tokenizer.json").is_file() and (paths.HEAVY_TODAY_PT / "tokenizer.json").is_file():
        tok_src = paths.HEAVY_TODAY_PT
    out = paths.run_subdir("ckpts", "page")
    meta = train_classifier(
        base_model=paths.DEBERTA_V3,
        train_rows=train_rows,
        val_rows=val_rows,
        out_dir=out,
        max_length=args.max_length,
        epochs=args.epochs,
        batch_size=args.batch_size,
        lr=args.lr,
        use_fast_tokenizer=False,  # DeBERTa-v3 SPM; Triton path uses slow tokenizer
        tokenizer_name=tok_src,
    )
    print(json.dumps(meta, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
