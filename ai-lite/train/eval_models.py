"""Held-out evaluation: new models vs today's edge_ai, invariance, latency."""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path

import numpy as np

from . import paths
from .calibrate import metrics_at
from .io_jsonl import load_jsonl
from .onnx_infer import OnnxClassifier
from .url_normalize import canonicalize_url, style_variants, url_model_text


def _latency(clf: OnnxClassifier, texts: list[str], warmup: int = 15) -> dict:
    for t in texts[:warmup]:
        clf.score(t)
    xs = texts[warmup:] or texts
    times = []
    for t in xs:
        t0 = time.perf_counter()
        clf.score(t)
        times.append((time.perf_counter() - t0) * 1000.0)
    times.sort()

    def pct(p: float) -> float:
        if not times:
            return 0.0
        i = min(len(times) - 1, max(0, int(round((p / 100.0) * (len(times) - 1)))))
        return times[i]

    return {
        "n": len(times),
        "p50_ms": pct(50),
        "p95_ms": pct(95),
        "mean_ms": statistics.fmean(times) if times else 0.0,
        "threads": 4,
        "device": "cpu",
    }


def _gpu_latency_pytorch(ckpt: Path, texts: list[str], max_length: int, warmup: int = 10) -> dict:
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    if not torch.cuda.is_available():
        return {"skipped": True, "reason": "cuda_unavailable"}
    tok = AutoTokenizer.from_pretrained(str(ckpt), use_fast=True)
    model = AutoModelForSequenceClassification.from_pretrained(str(ckpt), num_labels=2)
    model.to("cuda").eval()
    def one(text: str) -> None:
        enc = tok(text, return_tensors="pt", truncation=True, max_length=max_length, padding="max_length")
        enc = {k: v.cuda() for k, v in enc.items()}
        with torch.no_grad():
            model(**enc)
    for t in texts[:warmup]:
        one(t)
        torch.cuda.synchronize()
    xs = texts[warmup:] or texts
    times = []
    for t in xs:
        torch.cuda.synchronize()
        t0 = time.perf_counter()
        one(t)
        torch.cuda.synchronize()
        times.append((time.perf_counter() - t0) * 1000.0)
    times.sort()
    def pct(p: float) -> float:
        i = min(len(times) - 1, max(0, int(round((p / 100.0) * (len(times) - 1)))))
        return times[i]
    return {
        "n": len(times),
        "p50_ms": pct(50),
        "p95_ms": pct(95),
        "mean_ms": statistics.fmean(times),
        "device": torch.cuda.get_device_name(0),
        "skipped": False,
    }


def _slice_rows(rows: list[dict], source: str | None = None, label: int | None = None) -> list[dict]:
    out = [r for r in rows if r["split"] == "test"]
    if source:
        out = [r for r in out if r["source"] == source]
    if label is not None:
        out = [r for r in out if int(r["label"]) == label]
    return out


def _eval_set(clf: OnnxClassifier, rows: list[dict], thr: float, text_key: str = "text") -> dict:
    if not rows:
        return {"n": 0}
    scores = np.array([clf.score(r[text_key]) for r in rows], dtype=np.float64)
    labels = np.array([int(r["label"]) for r in rows], dtype=np.int32)
    m = metrics_at(scores, labels, thr)
    # Failure examples (no cherry-pick: first 8 FP and 8 FN in domain order)
    order = sorted(range(len(rows)), key=lambda i: rows[i]["domain"])
    fps, fns = [], []
    for i in order:
        pred = scores[i] >= thr
        y = bool(labels[i])
        item = {
            "url": rows[i]["url"],
            "domain": rows[i]["domain"],
            "source": rows[i]["source"],
            "score": float(scores[i]),
            "label": int(labels[i]),
        }
        if pred and not y and len(fps) < 8:
            fps.append(item)
        if (not pred) and y and len(fns) < 8:
            fns.append(item)
    m["false_positives_sample"] = fps
    m["false_negatives_sample"] = fns
    return m


def _invariance(clf: OnnxClassifier, rows: list[dict], thr: float, n: int = 40) -> dict:
    sample = rows[:n]
    agree = 0
    raw_agree = 0
    score_deltas = []
    raw_deltas = []
    n_var = 0
    for rec in sample:
        variants = style_variants(rec["raw_url"] or rec["url"])
        if len(variants) < 2:
            continue
        n_var += 1
        canon_text = url_model_text(variants[0][1])
        canon_score = clf.score(canon_text)
        canon_pred = canon_score >= thr
        v_agree = True
        for _name, url in variants[1:]:
            s = clf.score(url_model_text(url))  # with canonicalization
            score_deltas.append(abs(s - canon_score))
            if (s >= thr) != canon_pred:
                v_agree = False
            raw = clf.score(url)  # raw writing style, no canonicalize
            raw_deltas.append(abs(raw - canon_score))
            if (raw >= thr) == canon_pred:
                raw_agree += 1
        if v_agree:
            agree += 1
    return {
        "n_urls": n_var,
        "verdict_agree_with_canonicalize": agree / max(n_var, 1),
        "mean_abs_delta_with_canonicalize": float(np.mean(score_deltas) if score_deltas else 0.0),
        "mean_abs_delta_raw_uncanonicalized": float(np.mean(raw_deltas) if raw_deltas else 0.0),
        "raw_variant_verdict_agree_rate": raw_agree / max(len(raw_deltas), 1),
        "threshold": thr,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--latency-n", type=int, default=120)
    args = ap.parse_args()

    url_data = paths.RUN_DIR / "data" / "url_splits.jsonl"
    page_data = paths.RUN_DIR / "data" / "page_splits.jsonl"
    thr_path = paths.RUN_DIR / "eval" / "url_threshold.json"
    if not url_data.is_file():
        print(f"missing {url_data}", file=sys.stderr)
        return 2
    rows = load_jsonl(url_data)
    thr = 0.5
    if thr_path.is_file():
        thr = float(json.loads(thr_path.read_text())["chosen"]["threshold"])

    new_onnx = paths.RUN_DIR / "onnx" / "edge_ai" / "model.onnx"
    new_tok = paths.RUN_DIR / "onnx" / "edge_ai" / "tokenizer"
    if not new_onnx.is_file():
        print(f"missing {new_onnx}", file=sys.stderr)
        return 2
    new_clf = OnnxClassifier(new_onnx, new_tok, max_length=128)

    today = None
    if paths.EDGE_TODAY_ONNX.is_file() and (paths.EDGE_TODAY_TOK / "tokenizer.json").is_file():
        today = OnnxClassifier(paths.EDGE_TODAY_ONNX, paths.EDGE_TODAY_TOK, max_length=128)

    test_rows = [r for r in rows if r["split"] == "test"]
    print(f"scoring new URL model on {len(test_rows)} held-out URLs...", flush=True)
    new_scores = {r["url"]: new_clf.score(r["text"]) for r in test_rows}
    today_raw: dict[str, float] = {}
    today_canon: dict[str, float] = {}
    if today is not None:
        print(f"scoring today's keep3 on {len(test_rows)} URLs (raw + canonical)...", flush=True)
        for r in test_rows:
            today_canon[r["url"]] = today.score(r["text"])
            today_raw[r["url"]] = today.score(r.get("raw_url") or r["url"])

    def _metrics_from_cache(subset: list[dict], cache: dict[str, float], t: float) -> dict:
        if not subset:
            return {"n": 0}
        scores = np.array([cache[r["url"]] for r in subset], dtype=np.float64)
        labels = np.array([int(r["label"]) for r in subset], dtype=np.int32)
        m = metrics_at(scores, labels, t)
        order = sorted(range(len(subset)), key=lambda i: subset[i]["domain"])
        fps, fns = [], []
        for i in order:
            pred = scores[i] >= t
            y = bool(labels[i])
            item = {
                "url": subset[i]["url"],
                "domain": subset[i]["domain"],
                "source": subset[i]["source"],
                "score": float(scores[i]),
                "label": int(labels[i]),
            }
            if pred and not y and len(fps) < 8:
                fps.append(item)
            if (not pred) and y and len(fns) < 8:
                fns.append(item)
        m["false_positives_sample"] = fps
        m["false_negatives_sample"] = fns
        return m

    sets = {
        "tranco_top2000": _slice_rows(rows, "tranco_top2000", 0),
        "tranco_longtail": _slice_rows(rows, "tranco_longtail", 0),
        "phishing_primary": _slice_rows(rows, "phishing_primary", 1),
        "openphish_fresh": _slice_rows(rows, "openphish_fresh", 1),
        "phishunt_fresh": _slice_rows(rows, "phishunt_fresh", 1),
        "test_all": test_rows,
    }

    report: dict = {
        "threshold": thr,
        "url_new": {},
        "url_new_at_0_5": {},
        "url_today_keep3": {},
        "invariance": {},
        "latency": {},
    }
    for name, subset in sets.items():
        report["url_new"][name] = _metrics_from_cache(subset, new_scores, thr)
        report["url_new_at_0_5"][name] = _metrics_from_cache(subset, new_scores, 0.5)
        if today is not None:
            report["url_today_keep3"][name] = {
                "raw_input_thr_0.5": _metrics_from_cache(subset, today_raw, 0.5),
                "canonical_input_thr_0.5": _metrics_from_cache(subset, today_canon, 0.5),
            }

    inv_rows = sets["tranco_top2000"][:25] + sets["phishing_primary"][:25]
    report["invariance"]["new_url"] = _invariance(new_clf, inv_rows, thr)
    if today is not None:
        report["invariance"]["today_keep3"] = _invariance(today, inv_rows, 0.5)

    lat_texts = [r["text"] for r in (sets["tranco_top2000"] + sets["phishing_primary"])][: args.latency_n]
    report["latency"]["url_new_cpu_int8"] = _latency(new_clf, lat_texts)
    report["latency"]["url_new_gpu_pytorch"] = _gpu_latency_pytorch(
        paths.RUN_DIR / "ckpts" / "url", lat_texts, max_length=128
    )
    if today is not None:
        report["latency"]["today_keep3_cpu_int8"] = _latency(today, lat_texts)

    page_onnx = paths.RUN_DIR / "onnx" / "heavy_ai" / "model.onnx"
    page_tok = paths.RUN_DIR / "onnx" / "heavy_ai" / "tokenizer"
    if page_onnx.is_file() and page_data.is_file():
        page_rows = [r for r in load_jsonl(page_data) if r["split"] == "test"]
        page_clf = OnnxClassifier(page_onnx, page_tok, max_length=256)
        # Calibrate page model on val at same FPR target.
        from .calibrate import pick_threshold

        val_page = [r for r in load_jsonl(page_data) if r["split"] == "val"]
        if val_page:
            vs = np.array([page_clf.score(r["text"]) for r in val_page])
            vl = np.array([int(r["label"]) for r in val_page])
            picked = pick_threshold(vs, vl, 0.02)
            page_thr = float(picked["chosen"]["threshold"])
            (paths.run_subdir("eval") / "page_threshold.json").write_text(json.dumps(picked, indent=2) + "\n")
        else:
            page_thr = 0.5
        report["page"] = {
            "threshold": page_thr,
            "test": _eval_set(page_clf, page_rows, page_thr),
            "latency_cpu_int8": _latency(page_clf, [r["text"] for r in page_rows[:80]] or ["TITLE: x\nBODY: y"]),
            "latency_gpu_pytorch": _gpu_latency_pytorch(
                paths.RUN_DIR / "ckpts" / "page",
                [r["text"] for r in page_rows[:80]],
                max_length=256,
            ),
        }
        if paths.HEAVY_TODAY_ONNX.is_file() and (paths.HEAVY_TODAY_TOK / "tokenizer.json").is_file():
            heavy_today = OnnxClassifier(paths.HEAVY_TODAY_ONNX, paths.HEAVY_TODAY_TOK, max_length=128)
            report["page"]["today_heavy_test_thr_0.5"] = _eval_set(heavy_today, page_rows, 0.5)

    out = paths.run_subdir("eval") / "eval_report.json"
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: report[k] for k in report if k != "url_today_keep3"}, indent=2)[:8000])
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
