#!/usr/bin/env python3
"""Verify sidecar Prometheus counters are monotonic over a time window (multiprocess sanity)."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from typing import Any


def prom_query_range(prom_url: str, query: str, start: float, end: float, step: int = 15) -> list[tuple[float, float]]:
    out = subprocess.check_output(
        [
            "curl", "-sfG", f"{prom_url}/api/v1/query_range",
            "--data-urlencode", f"query={query}",
            "--data-urlencode", f"start={start}",
            "--data-urlencode", f"end={end}",
            "--data-urlencode", f"step={step}",
        ],
        text=True,
    )
    payload = json.loads(out)
    results = payload.get("data", {}).get("result", [])
    if not results:
        return []
    series = results[0].get("values", [])
    return [(float(ts), float(val)) for ts, val in series]


def check_monotonic(values: list[tuple[float, float]], *, tolerance: float = 0.0) -> tuple[bool, str]:
    if len(values) < 2:
        return True, "insufficient samples"
    prev = values[0][1]
    for ts, val in values[1:]:
        if val + tolerance < prev:
            return False, f"decrease at ts={ts}: {prev} -> {val}"
        prev = val
    return True, "ok"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--prom-url", default="http://127.0.0.1:9090")
    ap.add_argument("--start-ts", type=float, required=True)
    ap.add_argument("--end-ts", type=float, required=True)
    ap.add_argument("--step", type=int, default=15)
    ap.add_argument("--json-out")
    args = ap.parse_args()

    queries = {
        "classify_path": 'sum(swg_classify_path_total{path="policy_hit"})',
        "coalesce_waiters_cache": 'sum(swg_classify_coalesced_waiters_total{scope="cache"})',
        "coalesce_waiters_redis": 'sum(swg_classify_coalesced_waiters_total{scope="redis"})',
        "http_classify": 'sum(http_requests_total{endpoint="/classify"})',
    }

    report: dict[str, Any] = {"pass": True, "checks": {}}
    for name, q in queries.items():
        try:
            series = prom_query_range(args.prom_url, q, args.start_ts, args.end_ts, args.step)
            ok, detail = check_monotonic(series)
        except Exception as exc:
            ok, detail, series = False, str(exc), []
        report["checks"][name] = {"ok": ok, "detail": detail, "samples": len(series)}
        if not ok:
            report["pass"] = False

    text = json.dumps(report, indent=2)
    if args.json_out:
        open(args.json_out, "w").write(text + "\n")
    print(text)
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
