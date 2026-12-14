#!/usr/bin/env python3
"""A2b — AI quality audit on a live lite box (report only).

Hits real /classify triage (edge → slow path) on long-tail benign + phishing.
Requires MILVUS_INSERTS_DISABLED=1 on the sidecar. Does not change thresholds.

Also scrapes /metrics (admin JWT) before/after for triage_path + page_fetch deltas.

Usage (on the appliance, lists temporarily off / unknown-only path):
  MILVUS_INSERTS_DISABLED=1  # already set in sidecar env
  python3 scripts/appliance/a2b-ai-quality-audit.py \\
    --base http://127.0.0.1:8010 --jwt "$CLASSIFY_JWT" \\
    --metrics-jwt "$ADMIN_JWT" \\
    --good ai-lite-workspace/bench/corpora/tranco-longtail-1000.txt \\
    --bad  ai-lite-workspace/bench/corpora/phishing-primary.txt \\
    --out  docs/audits/.../a2b-audit.json
"""
from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
import time
from pathlib import Path

import httpx


def load_urls(path: Path, limit: int | None) -> list[str]:
    rows = [ln.strip() for ln in path.read_text().splitlines() if ln.strip() and not ln.startswith("#")]
    return rows[:limit] if limit else rows


_PROM_LINE = re.compile(
    r'^(?P<name>[a-zA-Z_:][a-zA-Z0-9_:]*)\{(?P<labels>[^}]*)\}\s+(?P<value>[-+eE0-9.]+)\s*$'
)
_PROM_NOLABEL = re.compile(r'^(?P<name>[a-zA-Z_:][a-zA-Z0-9_:]*)\s+(?P<value>[-+eE0-9.]+)\s*$')


def scrape_metrics(client: httpx.Client, base: str, jwt: str | None) -> dict[str, float]:
    if not jwt:
        return {}
    r = client.get(
        f"{base.rstrip('/')}/metrics",
        headers={"Authorization": f"Bearer {jwt}"},
        timeout=30.0,
    )
    r.raise_for_status()
    out: dict[str, float] = {}
    for line in r.text.splitlines():
        if not line or line.startswith("#"):
            continue
        m = _PROM_LINE.match(line) or _PROM_NOLABEL.match(line)
        if not m:
            continue
        name = m.group("name")
        if name not in ("swg_triage_path_total", "swg_page_fetch_total", "swg_classify_path_total"):
            continue
        labels = m.groupdict().get("labels") or ""
        key = f"{name}|{labels}" if labels else name
        out[key] = float(m.group("value"))
    return out


def metrics_delta(before: dict[str, float], after: dict[str, float]) -> dict[str, float]:
    keys = set(before) | set(after)
    return {k: round(after.get(k, 0.0) - before.get(k, 0.0), 3) for k in sorted(keys)}


def classify(client: httpx.Client, base: str, jwt: str, url: str) -> dict:
    t0 = time.perf_counter()
    r = client.post(
        f"{base.rstrip('/')}/classify",
        headers={"Authorization": f"Bearer {jwt}", "Content-Type": "application/json"},
        json={"url": url},
        timeout=60.0,
    )
    ms = (time.perf_counter() - t0) * 1000.0
    body: dict = {}
    try:
        body = r.json()
    except Exception:
        body = {"raw": r.text[:500]}
    return {
        "url": url,
        "http": r.status_code,
        "latency_ms": round(ms, 1),
        "verdict": (body.get("verdict") or body.get("action") or "").lower(),
        "score": body.get("score"),
        "reason": body.get("reason") or body.get("detail"),
        "path": body.get("path") or body.get("triage_path") or body.get("ml_path"),
        "body": body,
    }


def summarize(rows: list[dict], label: str, *, triage_delta: dict[str, float] | None = None) -> dict:
    n = len(rows)
    verdicts = {"allow": 0, "rbi": 0, "block": 0, "other": 0}
    lat = []
    for r in rows:
        v = r["verdict"]
        if v in verdicts:
            verdicts[v] += 1
        else:
            verdicts["other"] += 1
        lat.append(r["latency_ms"])
    lat_sorted = sorted(lat) if lat else [0.0]
    p95 = lat_sorted[min(len(lat_sorted) - 1, int(len(lat_sorted) * 0.95))]

    slow_n = 0.0
    if triage_delta:
        for k, v in triage_delta.items():
            if "swg_triage_path_total|" in k and (
                'path="full_parallel"' in k or 'path="milvus_only"' in k
            ):
                slow_n += max(0.0, v)
    slow_pct = round(100.0 * slow_n / n, 2) if n else None

    fetch_ok = fetch_total = 0.0
    if triage_delta:
        for k, v in triage_delta.items():
            if not k.startswith("swg_page_fetch_total|"):
                continue
            fetch_total += max(0.0, v)
            if 'result="ok"' in k:
                fetch_ok += max(0.0, v)
    fetch_pct = round(100.0 * fetch_ok / fetch_total, 2) if fetch_total else None

    return {
        "label": label,
        "n": n,
        "allow_pct": round(100.0 * verdicts["allow"] / n, 2) if n else None,
        "rbi_pct": round(100.0 * verdicts["rbi"] / n, 2) if n else None,
        "block_pct": round(100.0 * verdicts["block"] / n, 2) if n else None,
        "other_pct": round(100.0 * verdicts["other"] / n, 2) if n else None,
        "counts": verdicts,
        "slow_path_pct": slow_pct,
        "slow_path_n": int(slow_n) if triage_delta is not None else None,
        "fetch_success_pct": fetch_pct,
        "fetch_ok_n": int(fetch_ok) if triage_delta is not None else None,
        "fetch_total_n": int(fetch_total) if triage_delta is not None else None,
        "latency_ms": {
            "p50": round(statistics.median(lat), 1) if lat else None,
            "p95": round(p95, 1),
            "mean": round(statistics.mean(lat), 1) if lat else None,
        },
        "triage_delta": triage_delta or {},
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8010")
    ap.add_argument("--jwt", required=True)
    ap.add_argument("--metrics-jwt", default="", help="admin-audience JWT for GET /metrics")
    ap.add_argument("--good", required=True, type=Path)
    ap.add_argument("--bad", required=True, type=Path)
    ap.add_argument("--limit", type=int, default=0, help="0 = all")
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()
    lim = args.limit or None

    report = {
        "note": "A2b report only — no threshold/model changes",
        "base": args.base,
        "sets": {},
        "rows": {},
        "metrics": {},
    }
    with httpx.Client() as client:
        for key, path in (("good_longtail", args.good), ("bad_phish", args.bad)):
            urls = load_urls(path, lim)
            print(f"==> {key} n={len(urls)}", flush=True)
            before = scrape_metrics(client, args.base, args.metrics_jwt or None)
            rows = []
            for i, u in enumerate(urls, 1):
                rows.append(classify(client, args.base, args.jwt, u))
                if i % 50 == 0:
                    print(f"  [{i}/{len(urls)}]", flush=True)
            after = scrape_metrics(client, args.base, args.metrics_jwt or None)
            delta = metrics_delta(before, after)
            report["rows"][key] = rows
            report["sets"][key] = summarize(rows, key, triage_delta=delta)
            report["metrics"][key] = {"before": before, "after": after, "delta": delta}
            print(json.dumps(report["sets"][key], indent=2), flush=True)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    slim = dict(report)
    slim["rows"] = {
        k: [{kk: vv for kk, vv in r.items() if kk != "body"} for r in rows]
        for k, rows in report["rows"].items()
    }
    args.out.write_text(json.dumps(slim, indent=2))
    print(f"wrote {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
