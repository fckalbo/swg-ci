"""Train the small URL model (DistilBERT) on the domain-split dataset."""
from __future__ import annotations

import argparse
import json
import sys

from . import paths
from .io_jsonl import load_jsonl
from .train_loop import train_classifier


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--epochs", type=int, default=2)
    ap.add_argument("--batch-size", type=int, default=32)
    ap.add_argument("--max-length", type=int, default=128)
    ap.add_argument("--lr", type=float, default=2e-5)
    args = ap.parse_args()

    data = paths.RUN_DIR / "data" / "url_splits.jsonl"
    if not data.is_file():
        print(f"missing {data} — run python -m train.dataset_build first", file=sys.stderr)
        return 2
    if not (paths.DISTILBERT / "model.safetensors").is_file():
        print(f"missing DistilBERT weights: {paths.DISTILBERT}", file=sys.stderr)
        return 2

    rows = load_jsonl(data)
    train_rows = [r for r in rows if r["split"] == "train" and r["kind"] == "url"]
    val_rows = [r for r in rows if r["split"] == "val" and r["kind"] == "url"]
    out = paths.run_subdir("ckpts", "url")
    meta = train_classifier(
        base_model=paths.DISTILBERT,
        train_rows=train_rows,
        val_rows=val_rows,
        out_dir=out,
        max_length=args.max_length,
        epochs=args.epochs,
        batch_size=args.batch_size,
        lr=args.lr,
        use_fast_tokenizer=True,
    )
    print(json.dumps(meta, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
