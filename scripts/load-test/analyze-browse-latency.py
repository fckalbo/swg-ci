#!/usr/bin/env python3
"""Build L1/L2/sidecar latency report from Prometheus snapshots + classify_timing logs."""
from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _prom_value(payload: dict[str, Any], name: str, labels: dict[str, str] | None = None) -> float:
    total = 0.0
    for row in payload.get("data", {}).get("result", []):
        metric = row.get("metric", {})
        if metric.get("__name__") != name:
            continue
        if labels:
            if any(metric.get(k) != v for k, v in labels.items()):
                continue
        try:
            total += float(row["value"][1])
        except (KeyError, TypeError, ValueError):
            continue
    return total


def _delta(start: dict[str, Any], end: dict[str, Any], name: str, labels: dict[str, str] | None = None) -> float:
    return max(0.0, _prom_value(end, name, labels) - _prom_value(start, name, labels))


def _hist_avg(payload: dict[str, Any], name: str) -> float | None:
    s = _prom_value(payload, f"{name}_sum")
    c = _prom_value(payload, name + "_count")
    if c <= 0:
        return None
    return s / c


def _parse_classify_timing_logs(text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        if "classify_timing" not in line and "Classify timing:" not in line:
            continue
        m = re.search(r"\{.*\}", line)
        if not m:
            continue
        try:
            obj = json.loads(m.group(0))
            if obj.get("msg") == "classify_timing" or "phases_s" in obj:
                if "phases_s" not in obj and "total_handler_s" in obj:
                    rows.append(obj)
                elif "phases_s" in obj:
                    rows.append(obj)
        except json.JSONDecodeError:
            continue
    return rows


def _phase_stats(rows: list[dict[str, Any]]) -> dict[str, dict[str, float | int]]:
    phases: dict[str, list[float]] = defaultdict(list)
    totals: list[float] = []
    for row in rows:
        if "total_handler_s" in row:
            totals.append(float(row["total_handler_s"]) * 1000.0)
        for phase, sec in (row.get("phases_s") or {}).items():
            phases[phase].append(float(sec) * 1000.0)

    def summarize(vals: list[float]) -> dict[str, float | int]:
        if not vals:
            return {"count": 0, "p50_ms": 0.0, "p95_ms": 0.0, "avg_ms": 0.0}
        s = sorted(vals)
        p50 = s[len(s) // 2]
        p95 = s[int(len(s) * 0.95)] if len(s) >= 20 else s[-1]
        return {
            "count": len(s),
            "p50_ms": round(p50, 2),
            "p95_ms": round(p95, 2),
            "avg_ms": round(statistics.mean(s), 2),
        }

    out = {k: summarize(v) for k, v in sorted(phases.items())}
    out["_total_handler"] = summarize(totals)
    return out


def build_report(
    *,
    start_prom: dict[str, Any],
    end_prom: dict[str, Any],
    browse_summary: dict[str, Any] | None,
    timing_rows: list[dict[str, Any]],
    duration_s: float,
) -> dict[str, Any]:
    l1 = {
        "suffix": int(_delta(start_prom, end_prom, "swg_l1_hit_total_suffix")),
        "exact": int(_delta(start_prom, end_prom, "swg_l1_hit_total_exact")),
        "bloom": int(_delta(start_prom, end_prom, "swg_l1_hit_total_bloom")),
        "miss": int(_delta(start_prom, end_prom, "swg_l1_hit_total_miss")),
    }
    l1_total = sum(l1.values())

    l2_cache = int(_delta(start_prom, end_prom, "swg_wasm_l2_shared_hit_total"))

    classify_paths = {
        "policy_hit": int(_delta(start_prom, end_prom, "swg_classify_path_total", {"path": "policy_hit"})),
        "cache_hit": int(_delta(start_prom, end_prom, "swg_classify_path_total", {"path": "cache_hit"})),
        "ml_path": int(_delta(start_prom, end_prom, "swg_classify_path_total", {"path": "ml_path"})),
        "fast_path": int(_delta(start_prom, end_prom, "swg_classify_path_total", {"path": "fast_path"})),
    }
    classify_requests = int(_delta(start_prom, end_prom, "http_requests_total", {"endpoint": "/classify"}))
    envoy_sidecar_upstream = int(_delta(start_prom, end_prom, "envoy_cluster_upstream_rq_total", {"cluster_name": "sidecar_cluster"}))
    if classify_requests == 0 and envoy_sidecar_upstream > 0:
        classify_requests = envoy_sidecar_upstream

    sidecar_avg_start = _hist_avg(start_prom, "swg_request_duration_seconds")
    sidecar_avg_end = _hist_avg(end_prom, "swg_request_duration_seconds")
    sidecar_avg_ms = None
    if sidecar_avg_start is not None and sidecar_avg_end is not None:
        sidecar_avg_ms = round((sidecar_avg_end - sidecar_avg_start) * 1000, 2) if sidecar_avg_end >= sidecar_avg_start else round(sidecar_avg_end * 1000, 2)

    triton_requests = int(_delta(start_prom, end_prom, "nv_inference_request_success"))
    triton_avg_us_start = _hist_avg(start_prom, "nv_inference_request_duration_us")
    triton_avg_us_end = _hist_avg(end_prom, "nv_inference_request_duration_us")
    triton_avg_ms = None
    if triton_avg_us_end is not None:
        triton_avg_ms = round(triton_avg_us_end / 1000.0, 2)

    phase_stats = _phase_stats(timing_rows)

    # Funnel: L1 miss → sidecar; L2 cache saves sidecar round-trip
    l1_miss_to_sidecar = l1["miss"]
    envoy_to_sidecar_est = max(0, classify_requests - l2_cache)

    report: dict[str, Any] = {
        "duration_s": duration_s,
        "browse_end_to_end": browse_summary or {},
        "request_funnel": {
            "l1_wasm_envoy": {**l1, "total": l1_total, "pct": ({k: round(100 * v / l1_total, 1) for k, v in l1.items()} if l1_total > 0 else {k: 0.0 for k in l1})},
            "l2_wasm_shared_cache_hits": l2_cache,
            "sidecar_classify_http_requests": classify_requests,
            "envoy_sidecar_upstream_rq": envoy_sidecar_upstream,
            "estimated_envoy_to_sidecar_calls": envoy_to_sidecar_est,
            "sidecar_paths": classify_paths,
        },
        "latency_ms": {
            "sidecar_classify_avg_from_histogram": sidecar_avg_ms,
            "triton_inference_avg": triton_avg_ms,
            "triton_requests": triton_requests,
            "classify_phase_breakdown": phase_stats,
        },
        "interpretation": {
            "l1": "Wasm local policy in Envoy (microseconds, not logged per-request). Miss → calls sidecar.",
            "l2": "Wasm shared verdict cache in Envoy. Hit → skips sidecar HTTP call.",
            "envoy_to_sidecar": "HTTP POST /classify or /classify/fast from Wasm; see total_handler in classify_timing.",
            "sidecar_phases": "Redis blocklist/whitelist, Triton/Milvus ML pipeline, etc.",
        },
    }

    # Bottleneck hint from phase p95
    phases_only = {k: v for k, v in phase_stats.items() if k != "_total_handler" and v.get("count", 0) > 10}
    if phases_only:
        worst = max(phases_only.items(), key=lambda kv: kv[1].get("p95_ms", 0))
        report["bottleneck_hint"] = {
            "phase": worst[0],
            "p95_ms": worst[1].get("p95_ms"),
            "count": worst[1].get("count"),
        }
    return report


def print_human(report: dict[str, Any]) -> None:
    print("=" * 72)
    print("PILOT BROWSE LATENCY REPORT")
    print("=" * 72)
    b = report.get("browse_end_to_end") or {}
    if b:
        print(f"\n## End-to-end (proxy browse sim)")
        print(f"  Requests:     {b.get('total', b.get('requests', '?'))}")
        print(f"  Success:      {b.get('success_pct', '?')}%")
        print(f"  p95 latency:  {b.get('p95_ms', '?')} ms")
        print(f"  Top codes:    {b.get('top_codes', {})}")

    f = report["request_funnel"]
    l1 = f["l1_wasm_envoy"]
    print(f"\n## L1 — Wasm in Envoy (local policy lookup)")
    print(f"  Total L1 lookups:  {l1['total']}")
    for k in ("suffix", "exact", "bloom", "miss"):
        print(f"    {k:8} {l1[k]:>8}  ({l1['pct'][k]}%)")
    print(f"  → L1 miss goes to sidecar: {l1['miss']}")

    print(f"\n## L2 — Wasm shared verdict cache (Envoy)")
    print(f"  Cache hits (skip sidecar): {f['l2_wasm_shared_cache_hits']}")

    print(f"\n## Envoy → Sidecar HTTP classify")
    print(f"  /classify requests:        {f['sidecar_classify_http_requests']}")
    print(f"  Est. Wasm→sidecar calls:   {f['estimated_envoy_to_sidecar_calls']}")
    cp = f["sidecar_paths"]
    print(f"  Sidecar paths:")
    for k, v in cp.items():
        print(f"    {k:12} {v}")

    lat = report["latency_ms"]
    print(f"\n## Latency (sidecar classify phases, ms)")
    if lat.get("sidecar_classify_avg_from_histogram"):
        print(f"  Avg /classify (histogram): {lat['sidecar_classify_avg_from_histogram']} ms")
    if lat.get("triton_requests"):
        print(f"  Triton inferences: {lat['triton_requests']}  avg {lat.get('triton_inference_avg')} ms")
    phases = lat.get("classify_phase_breakdown") or {}
    if phases.get("_total_handler", {}).get("count"):
        t = phases["_total_handler"]
        print(f"  total_handler (envoy→sidecar round-trip): p50={t['p50_ms']}ms p95={t['p95_ms']}ms n={t['count']}")
    print(f"  {'Phase':<28} {'count':>7} {'p50':>8} {'p95':>8} {'avg':>8}")
    for name, st in sorted(phases.items()):
        if name.startswith("_") or not st.get("count"):
            continue
        print(f"  {name:<28} {st['count']:>7} {st['p50_ms']:>7}ms {st['p95_ms']:>7}ms {st['avg_ms']:>7}ms")

    if report.get("bottleneck_hint"):
        h = report["bottleneck_hint"]
        print(f"\n## Slowest phase (by p95)")
        print(f"  {h['phase']}: p95={h['p95_ms']}ms (n={h['count']})")
    print()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--start-prom", required=True, type=Path)
    ap.add_argument("--end-prom", required=True, type=Path)
    ap.add_argument("--browse-summary", type=Path)
    ap.add_argument("--timing-log", type=Path)
    ap.add_argument("--duration", type=float, default=3600)
    ap.add_argument("--json-out", type=Path)
    args = ap.parse_args()

    start_prom = _load_json(args.start_prom)
    end_prom = _load_json(args.end_prom)
    browse = json.loads(args.browse_summary.read_text()) if args.browse_summary and args.browse_summary.is_file() else None
    timing_text = args.timing_log.read_text(encoding="utf-8", errors="replace") if args.timing_log and args.timing_log.is_file() else ""
    timing_rows = _parse_classify_timing_logs(timing_text)

    report = build_report(
        start_prom=start_prom,
        end_prom=end_prom,
        browse_summary=browse,
        timing_rows=timing_rows,
        duration_s=args.duration,
    )
    print_human(report)
    if args.json_out:
        args.json_out.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"Wrote {args.json_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
