#!/usr/bin/env python3
"""Build per-request and per-component timing report from timed mixed load test output."""
from __future__ import annotations

import json
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path

SERVER_TIMING_RE = re.compile(r"dur=([\d.]+)", re.I)
ENVOY_STAT_KEYS = (
    "cluster.sidecar_cluster.upstream_rq_time",
    "cluster.sidecar_cluster.upstream_rq_total",
    "cluster.sidecar_cluster.upstream_rq_completed",
    "cluster.dynamic_forward_proxy_cluster.upstream_rq_time",
    "cluster.dynamic_forward_proxy_cluster.upstream_rq_total",
    "http.ingress_http.downstream_rq_time",
    "http.ingress_http.downstream_rq_total",
)


def parse_server_timing(header: str | None) -> float | None:
    if not header:
        return None
    m = SERVER_TIMING_RE.search(header)
    return float(m.group(1)) if m else None


def parse_envoy_upstream(header: str | None) -> float | None:
    if not header:
        return None
    try:
        return float(header.strip())
    except ValueError:
        return None


def pct(sorted_vals: list[float], p: float) -> float | None:
    if not sorted_vals:
        return None
    idx = min(len(sorted_vals) - 1, int(len(sorted_vals) * p / 100))
    return round(sorted_vals[idx], 2)


def summarize_latencies(vals: list[float]) -> dict:
    if not vals:
        return {"count": 0, "p50": None, "p95": None, "p99": None, "max": None, "mean": None, "sum_ms": 0}
    s = sorted(vals)
    return {
        "count": len(vals),
        "p50": pct(s, 50),
        "p95": pct(s, 95),
        "p99": pct(s, 99),
        "max": round(max(s), 2),
        "mean": round(statistics.mean(s), 2),
        "sum_ms": round(sum(s), 2),
    }


def load_requests(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    rows = []
    with path.open() as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def parse_envoy_upstream_header(val) -> float | None:
    if val is None:
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def analyze_requests(rows: list[dict]) -> dict:
    by_workload: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        by_workload[r.get("workload", "unknown")].append(r)

    workloads = {}
    component_sums = {
        "client_e2e_ms": 0.0,
        "sidecar_ms": 0.0,
        "envoy_upstream_ms": 0.0,
        "proxy_overhead_ms": 0.0,
    }
    component_counts = defaultdict(int)

    for wl, items in sorted(by_workload.items()):
        e2e = [float(x["latency_ms"]) for x in items if x.get("ok")]
        sidecar = []
        envoy_up = []
        overhead = []
        for x in items:
            if not x.get("ok"):
                continue
            e2e_ms = float(x["latency_ms"])
            sc = parse_server_timing(x.get("server_timing"))
            eu = parse_envoy_upstream_header(x.get("envoy_upstream_ms"))
            if sc is not None:
                sidecar.append(sc)
                component_sums["sidecar_ms"] += sc
                component_counts["sidecar_ms"] += 1
            if eu is not None:
                envoy_up.append(eu)
                component_sums["envoy_upstream_ms"] += eu
                component_counts["envoy_upstream_ms"] += 1
            if sc is not None and e2e_ms >= sc:
                oh = e2e_ms - sc
                overhead.append(oh)
                component_sums["proxy_overhead_ms"] += oh
                component_counts["proxy_overhead_ms"] += 1
        component_sums["client_e2e_ms"] += sum(e2e)

        workloads[wl] = {
            "requests": len(items),
            "ok": sum(1 for x in items if x.get("ok")),
            "fail": sum(1 for x in items if not x.get("ok")),
            "client_e2e_ms": summarize_latencies(e2e),
            "sidecar_ms": summarize_latencies(sidecar),
            "envoy_upstream_ms": summarize_latencies(envoy_up),
            "proxy_overhead_ms": summarize_latencies(overhead),
        }

    return {
        "workloads": workloads,
        "component_aggregate_ms": {
            k: round(v, 2) for k, v in component_sums.items()
        },
        "component_samples": dict(component_counts),
    }


def parse_docker_stats(path: Path) -> dict:
    if not path.is_file():
        return {}
    by_container: dict[str, list[float]] = defaultdict(list)
    with path.open() as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 3:
                continue
            name = parts[1]
            cpu = parts[2].replace("%", "").strip()
            try:
                by_container[name].append(float(cpu))
            except ValueError:
                pass
    out = {}
    for name, cpus in sorted(by_container.items()):
        out[name] = {
            "samples": len(cpus),
            "cpu_avg_pct": round(statistics.mean(cpus), 2) if cpus else None,
            "cpu_max_pct": round(max(cpus), 2) if cpus else None,
        }
    return out


def parse_envoy_delta(start_path: Path, end_path: Path) -> dict:
    if not start_path.is_file() or not end_path.is_file():
        return {}
    start_raw = json.loads(start_path.read_text())
    end_raw = json.loads(end_path.read_text())
    start = {s["name"]: s for s in start_raw.get("stats", []) if "name" in s}
    end = {s["name"]: s for s in end_raw.get("stats", []) if "name" in s}
    out = {}
    for key in ENVOY_STAT_KEYS:
        s0 = start.get(key, {}).get("value")
        s1 = end.get(key, {}).get("value")
        if s0 is None or s1 is None:
            continue
        try:
            delta = int(s1) - int(s0)
        except (TypeError, ValueError):
            continue
        out[key] = delta
        if "rq_time" in key and delta > 0:
            rq_key = key.replace("_time", "_total")
            rq = out.get(rq_key) or (int(end.get(rq_key, {}).get("value", 0)) - int(start.get(rq_key, {}).get("value", 0)))
            if rq > 0:
                out[key + "_avg_ms"] = round(delta / rq / 1000, 3)
    return out


def build_report(out_dir: Path) -> dict:
    results_path = out_dir / "results.json"
    meta = {}
    levels_out = []
    if results_path.is_file():
        meta = json.loads(results_path.read_text()).get("meta", {})

    for level_dir in sorted(out_dir.glob("level-*")):
        workers = int(level_dir.name.split("-", 1)[1])
        req_path = level_dir / "requests.jsonl"
        rows = load_requests(req_path)
        req_analysis = analyze_requests(rows)
        docker = parse_docker_stats(level_dir / "docker-stats.tsv")
        envoy_a = parse_envoy_delta(
            level_dir / "envoy-a-stats-start.json",
            level_dir / "envoy-a-stats-end.json",
        )
        envoy_b = parse_envoy_delta(
            level_dir / "envoy-b-stats-start.json",
            level_dir / "envoy-b-stats-end.json",
        )
        duration_s = meta.get("duration_s")
        if duration_s is None and rows:
            ts = [r.get("ts_epoch") for r in rows if r.get("ts_epoch")]
            if ts:
                duration_s = round(max(ts) - min(ts), 1)

        levels_out.append(
            {
                "workers": workers,
                "duration_s": duration_s,
                "requests_recorded": len(rows),
                "timing": req_analysis,
                "docker_cpu": docker,
                "envoy_a_delta": envoy_a,
                "envoy_b_delta": envoy_b,
            }
        )

    return {"meta": meta, "levels": levels_out}


def write_markdown(report: dict, path: Path) -> None:
    lines = [
        "# Timed mixed load test — per-request & component breakdown",
        "",
    ]
    meta = report.get("meta", {})
    if meta:
        lines += [
            f"- Proxy: `{meta.get('proxy', '')}`",
            f"- Duration per level: **{meta.get('duration_s', '?')}s**",
            f"- Think time: **{meta.get('think_time_s', [])}**",
            "",
        ]

    for level in report.get("levels", []):
        n = level["workers"]
        dur = level.get("duration_s") or "?"
        lines += [
            f"## {n} workers — wall clock **{dur}s**",
            "",
            "### Client end-to-end (per request)",
            "",
            "| Workload | OK | Fail | p50 ms | p95 ms | mean ms | total active ms |",
            "|----------|---:|-----:|-------:|-------:|--------:|----------------:|",
        ]
        for wl, w in level["timing"]["workloads"].items():
            e2e = w["client_e2e_ms"]
            lines.append(
                f"| {wl} | {w['ok']} | {w['fail']} | {e2e.get('p50', '-')} | {e2e.get('p95', '-')} "
                f"| {e2e.get('mean', '-')} | {e2e.get('sum_ms', '-')} |"
            )

        agg = level["timing"]["component_aggregate_ms"]
        lines += [
            "",
            "### Component time (aggregated across all successful requests)",
            "",
            "| Layer | Total ms | Notes |",
            "|-------|----------:|-------|",
            f"| Client E2E (sum of latencies) | {agg.get('client_e2e_ms', 0):,.0f} | wall time all workers in parallel; not sequential |",
            f"| Sidecar (`Server-Timing`) | {agg.get('sidecar_ms', 0):,.0f} | {level['timing']['component_samples'].get('sidecar_ms', 0)} samples |",
            f"| Envoy upstream header | {agg.get('envoy_upstream_ms', 0):,.0f} | time Envoy reports to origin |",
            f"| Proxy overhead (E2E − sidecar) | {agg.get('proxy_overhead_ms', 0):,.0f} | HAProxy + Envoy Wasm + network |",
            "",
            "### Container CPU during test (docker stats samples)",
            "",
            "| Container | Avg CPU % | Max CPU % |",
            "|-----------|----------:|----------:|",
        ]
        for name, stats in level.get("docker_cpu", {}).items():
            short = name.replace("swg-project-", "").replace("-1", "")
            lines.append(
                f"| {short} | {stats.get('cpu_avg_pct', '-')} | {stats.get('cpu_max_pct', '-')} |"
            )

        for label, ed in [("Envoy-A", level.get("envoy_a_delta", {})), ("Envoy-B", level.get("envoy_b_delta", {}))]:
            if not ed:
                continue
            lines += ["", f"### {label} stats delta", ""]
            for k, v in sorted(ed.items()):
                lines.append(f"- `{k}`: {v}")

        lines.append("")

    path.write_text("\n".join(lines) + "\n")


def main() -> None:
    out_dir = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    report = build_report(out_dir)
    json_path = out_dir / "timing-report.json"
    md_path = out_dir / "TIMING-REPORT.md"
    json_path.write_text(json.dumps(report, indent=2))
    write_markdown(report, md_path)
    print(f"Wrote {json_path}")
    print(f"Wrote {md_path}")


if __name__ == "__main__":
    main()
