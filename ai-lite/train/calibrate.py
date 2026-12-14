"""Pick a threshold for a target false-positive rate on unseen legitimate domains."""
from __future__ import annotations

import argparse
import json
import sys

import numpy as np

from . import paths
from .io_jsonl import load_jsonl


TARGET_FPR = 0.02


def metrics_at(scores: np.ndarray, labels: np.ndarray, thr: float) -> dict:
    pred = scores >= thr
    y = labels.astype(bool)
    tp = int((pred & y).sum())
    fp = int((pred & ~y).sum())
    tn = int((~pred & ~y).sum())
    fn = int((~pred & y).sum())
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    fpr = fp / max(fp + tn, 1)
    f1 = 2 * prec * rec / max(prec + rec, 1e-12)
    return {
        "threshold": thr,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": prec,
        "recall": rec,
        "fpr": fpr,
        "f1": f1,
        "n": int(len(labels)),
        "n_pos": int(y.sum()),
        "n_neg": int((~y).sum()),
    }


def pick_threshold(scores: np.ndarray, labels: np.ndarray, target_fpr: float = TARGET_FPR) -> dict:
    """Highest recall whose FPR on this set is ≤ target_fpr. Falls back to max-F1 if impossible."""
    grid = np.unique(np.concatenate([np.linspace(0.05, 0.95, 91), scores]))
    grid.sort()
    feasible = []
    all_rows = []
    for thr in grid:
        row = metrics_at(scores, labels, float(thr))
        all_rows.append(row)
        if row["fpr"] <= target_fpr + 1e-12:
            feasible.append(row)
    if feasible:
        chosen = max(feasible, key=lambda r: (r["recall"], r["precision"], r["threshold"]))
        rule = f"max_recall_at_fpr_le_{target_fpr}"
    else:
        chosen = max(all_rows, key=lambda r: (r["f1"], -r["fpr"]))
        rule = "fallback_max_f1_target_fpr_unachievable"
    return {"chosen": chosen, "rule": rule, "target_fpr": target_fpr}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target-fpr", type=float, default=TARGET_FPR)
    args = ap.parse_args()

    onnx = paths.RUN_DIR / "onnx" / "edge_ai" / "model.onnx"
    tok = paths.RUN_DIR / "onnx" / "edge_ai" / "tokenizer"
    data = paths.RUN_DIR / "data" / "url_splits.jsonl"
    if not onnx.is_file():
        print(f"missing {onnx}", file=sys.stderr)
        return 2
    from .onnx_infer import OnnxClassifier

    rows = [r for r in load_jsonl(data) if r["split"] == "val"]
    clf = OnnxClassifier(onnx, tok, max_length=128, intra_threads=4)
    scores = np.array([clf.score(r["text"]) for r in rows], dtype=np.float64)
    labels = np.array([int(r["label"]) for r in rows], dtype=np.int32)
    result = pick_threshold(scores, labels, args.target_fpr)
    result["n_val"] = len(rows)
    # Also store 0.5 for comparison with today's edge_ai.
    result["at_0_5"] = metrics_at(scores, labels, 0.5)
    out = paths.run_subdir("eval") / "url_threshold.json"
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
