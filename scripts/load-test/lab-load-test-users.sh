#!/usr/bin/env bash
# Load test SWG appliance at 50 / 100 / 500 / 1000 concurrent users.
#
#   ./scripts/load-test/lab-load-test-users.sh
#   PROXY_URL=http://127.0.0.1:80 DURATION=30 ./scripts/load-test/lab-load-test-users.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROXY_URL="${PROXY_URL:-http://127.0.0.1:80}"
TARGET_URL="${TARGET_URL:-http://example.com/}"
SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"
DURATION="${DURATION:-30}"
USER_LEVELS="${USER_LEVELS:-50 100 500 1000}"
OUT_DIR="${OUT_DIR:-${ROOT}/benchmark-results/lab-load-$(date +%Y%m%d-%H%M%S)}"

mkdir -p "$OUT_DIR"

PYTHON="${ROOT}/sidecar/.venv/bin/python"
if [[ ! -x "$PYTHON" ]]; then
  echo "ERROR: sidecar venv missing — run scripts/appliance/setup-appliance-dev-env.sh" >&2
  exit 1
fi
if ! "$PYTHON" -c "import aiohttp" 2>/dev/null; then
  if command -v uv >/dev/null 2>&1; then
    uv pip install --python "$PYTHON" -q aiohttp
  else
    "$PYTHON" -m pip install -q aiohttp
  fi
fi

"$PYTHON" - "$OUT_DIR" <<'PY'
import asyncio
import json
import os
import statistics
import sys
import time
from dataclasses import dataclass, field
from typing import List

try:
    import aiohttp
except ImportError:
    print("ERROR: aiohttp not available in sidecar venv", file=sys.stderr)
    sys.exit(1)

OUT_DIR = sys.argv[1]
PROXY = os.environ.get("PROXY_URL", "http://127.0.0.1:80")
TARGET = os.environ.get("TARGET_URL", "http://example.com/")
SIDECAR = os.environ.get("SIDECAR_URL", "http://127.0.0.1:8010").rstrip("/")
DURATION = int(os.environ.get("DURATION", "30"))
LEVELS = [int(x) for x in os.environ.get("USER_LEVELS", "50 100 500 1000").split()]


@dataclass
class RunStats:
    users: int
    label: str
    ok: int = 0
    fail: int = 0
    latencies_ms: List[float] = field(default_factory=list)
    errors: dict = field(default_factory=dict)

    def record(self, ok: bool, latency_ms: float, err: str = ""):
        if ok:
            self.ok += 1
            self.latencies_ms.append(latency_ms)
        else:
            self.fail += 1
            self.errors[err or "unknown"] = self.errors.get(err or "unknown", 0) + 1

    def summary(self) -> dict:
        total = self.ok + self.fail
        l = sorted(self.latencies_ms)
        pct = lambda p: l[int(len(l) * p / 100)] if l else None
        elapsed_hint = DURATION
        rps = round(self.ok / elapsed_hint, 1) if elapsed_hint else 0
        return {
            "users": self.users,
            "label": self.label,
            "duration_s": DURATION,
            "total_requests": total,
            "ok": self.ok,
            "fail": self.fail,
            "success_pct": round(100 * self.ok / total, 2) if total else 0,
            "rps": rps,
            "latency_ms": {
                "p50": round(pct(50), 1) if l else None,
                "p95": round(pct(95), 1) if l else None,
                "p99": round(pct(99), 1) if l else None,
                "max": round(max(l), 1) if l else None,
                "mean": round(statistics.mean(l), 1) if l else None,
            },
            "errors": self.errors,
        }


async def worker_proxy(session: aiohttp.ClientSession, stats: RunStats, stop_at: float):
    while time.monotonic() < stop_at:
        t0 = time.perf_counter()
        try:
            async with session.get(
                TARGET,
                proxy=PROXY,
                timeout=aiohttp.ClientTimeout(total=30),
            ) as resp:
                await resp.read()
                stats.record(200 <= resp.status < 400, (time.perf_counter() - t0) * 1000, f"http_{resp.status}")
        except Exception as e:
            stats.record(False, (time.perf_counter() - t0) * 1000, type(e).__name__)


async def worker_classify(session: aiohttp.ClientSession, stats: RunStats, stop_at: float):
    url = f"{SIDECAR}/classify/test-canary"
    while time.monotonic() < stop_at:
        t0 = time.perf_counter()
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                await resp.read()
                stats.record(resp.status == 200, (time.perf_counter() - t0) * 1000, f"http_{resp.status}")
        except Exception as e:
            stats.record(False, (time.perf_counter() - t0) * 1000, type(e).__name__)


async def run_load(users: int, label: str, worker_fn):
    stats = RunStats(users=users, label=label)
    stop_at = time.monotonic() + DURATION
    connector = aiohttp.TCPConnector(limit=users + 10, limit_per_host=users + 10)
    async with aiohttp.ClientSession(connector=connector) as session:
        tasks = [asyncio.create_task(worker_fn(session, stats, stop_at)) for _ in range(users)]
        await asyncio.gather(*tasks)
    return stats.summary()


async def main():
    results = {"proxy": [], "classify": [], "meta": {
        "proxy": PROXY, "target": TARGET, "sidecar": SIDECAR, "duration_s": DURATION,
    }}
    for n in LEVELS:
        print(f"\n==> Proxy load: {n} concurrent users, {DURATION}s", flush=True)
        s = await run_load(n, "proxy", worker_proxy)
        results["proxy"].append(s)
        print(json.dumps(s, indent=2), flush=True)
        await asyncio.sleep(5)
    for n in LEVELS:
        print(f"\n==> Classify load: {n} concurrent users, {DURATION}s", flush=True)
        s = await run_load(n, "classify", worker_classify)
        results["classify"].append(s)
        print(json.dumps(s, indent=2), flush=True)
        await asyncio.sleep(5)

    out_json = os.path.join(OUT_DIR, "results.json")
    out_md = os.path.join(OUT_DIR, "REPORT.md")
    with open(out_json, "w") as f:
        json.dump(results, f, indent=2)

    lines = [
        "# Lab load test — concurrent users",
        "",
        f"- Proxy: `{PROXY}` → `{TARGET}`",
        f"- Sidecar classify: `{SIDECAR}/classify/test-canary`",
        f"- Duration per level: **{DURATION}s**",
        "",
        "## Proxy (HAProxy → Envoy → sidecar path)",
        "",
        "| Users | OK | Fail | Success % | RPS | p50 ms | p95 ms | p99 ms |",
        "|------:|---:|-----:|----------:|----:|-------:|-------:|-------:|",
    ]
    for s in results["proxy"]:
        lat = s["latency_ms"]
        lines.append(
            f"| {s['users']} | {s['ok']} | {s['fail']} | {s['success_pct']}% | {s['rps']} | "
            f"{lat['p50'] or '-'} | {lat['p95'] or '-'} | {lat['p99'] or '-'} |"
        )
    lines += [
        "",
        "## Sidecar classify (direct :8010)",
        "",
        "| Users | OK | Fail | Success % | RPS | p50 ms | p95 ms | p99 ms |",
        "|------:|---:|-----:|----------:|----:|-------:|-------:|-------:|",
    ]
    for s in results["classify"]:
        lat = s["latency_ms"]
        lines.append(
            f"| {s['users']} | {s['ok']} | {s['fail']} | {s['success_pct']}% | {s['rps']} | "
            f"{lat['p50'] or '-'} | {lat['p95'] or '-'} | {lat['p99'] or '-'} |"
        )
    with open(out_md, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"\nWrote {out_json}\nWrote {out_md}")


asyncio.run(main())
PY

echo ""
echo "Load test complete: $OUT_DIR"
