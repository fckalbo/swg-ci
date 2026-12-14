#!/usr/bin/env bash
# Upload-only load through SWG proxy (isolates upload @200 gate metric).
#
#   ./scripts/load-test/lab-upload-only-test.sh
#   USER_LEVELS="50 100 200" DURATION=45 ./scripts/load-test/lab-upload-only-test.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROXY_URL="${PROXY_URL:-http://127.0.0.1:80}"
UPLOAD_URL="${UPLOAD_URL:-http://sidecar-a:8000/lab/benchmark/upload}"
UPLOAD_BYTES="${UPLOAD_BYTES:-65536}"
DURATION="${DURATION:-45}"
USER_LEVELS="${USER_LEVELS:-50 100 200}"
OUT_DIR="${OUT_DIR:-${ROOT}/benchmark-results/lab-upload-$(date +%Y%m%d-%H%M%S)}"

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

export PROXY_URL UPLOAD_URL UPLOAD_BYTES DURATION USER_LEVELS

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
    print("ERROR: aiohttp not available", file=sys.stderr)
    sys.exit(1)

OUT_DIR = sys.argv[1]
PROXY = os.environ.get("PROXY_URL", "http://127.0.0.1:80")
UPLOAD_URL = os.environ.get("UPLOAD_URL", "http://sidecar-a:8000/lab/benchmark/upload")
UPLOAD_BYTES = int(os.environ.get("UPLOAD_BYTES", "65536"))
DURATION = int(os.environ.get("DURATION", "45"))
LEVELS = [int(x) for x in os.environ.get("USER_LEVELS", "50 100 200").split()]
_upload_pace_ms = os.environ.get("UPLOAD_PACE_MS", "")
if _upload_pace_ms:
    UPLOAD_PACE_SEC = float(_upload_pace_ms) / 1000
elif "lab/benchmark" in UPLOAD_URL:
    UPLOAD_PACE_SEC = 0.01
else:
    UPLOAD_PACE_SEC = 0.0


@dataclass
class RunStats:
    workers: int
    ok: int = 0
    fail: int = 0
    latencies_ms: List[float] = field(default_factory=list)
    bytes_total: int = 0
    errors: dict = field(default_factory=dict)

    def record(self, ok: bool, latency_ms: float, nbytes: int = 0, err: str = ""):
        if ok:
            self.ok += 1
            self.latencies_ms.append(latency_ms)
            self.bytes_total += nbytes
        else:
            self.fail += 1
            key = err or "unknown"
            self.errors[key] = self.errors.get(key, 0) + 1

    def summary(self) -> dict:
        total = self.ok + self.fail
        l = sorted(self.latencies_ms)
        pct = lambda p: l[int(len(l) * p / 100)] if l else None
        mbps = (self.bytes_total * 8 / 1_000_000 / DURATION) if DURATION else 0
        return {
            "workers": self.workers,
            "duration_s": DURATION,
            "operations": total,
            "ok": self.ok,
            "fail": self.fail,
            "success_pct": round(100 * self.ok / total, 2) if total else 0,
            "ops_per_s": round(self.ok / DURATION, 2) if DURATION else 0,
            "bytes_total": self.bytes_total,
            "throughput_mbps": round(mbps, 2),
            "latency_ms": {
                "p50": round(pct(50), 1) if l else None,
                "p95": round(pct(95), 1) if l else None,
                "p99": round(pct(99), 1) if l else None,
                "max": round(max(l), 1) if l else None,
                "mean": round(statistics.mean(l), 1) if l else None,
            },
            "errors": self.errors,
        }


async def worker_upload(session: aiohttp.ClientSession, stats: RunStats, stop_at: float):
    payload = os.urandom(UPLOAD_BYTES)
    while time.monotonic() < stop_at:
        t0 = time.perf_counter()
        try:
            async with session.post(
                UPLOAD_URL,
                data=payload,
                proxy=PROXY,
                timeout=aiohttp.ClientTimeout(total=180, sock_read=120),
            ) as resp:
                body = await resp.read()
                ok = 200 <= resp.status < 400 and len(body) > 0
                stats.record(
                    ok,
                    (time.perf_counter() - t0) * 1000,
                    len(payload),
                    f"http_{resp.status}" if not ok else "",
                )
        except Exception as e:
            stats.record(False, (time.perf_counter() - t0) * 1000, err=type(e).__name__)
        if UPLOAD_PACE_SEC > 0:
            await asyncio.sleep(UPLOAD_PACE_SEC)


async def run_level(workers: int) -> dict:
    stats = RunStats(workers=workers)
    stop_at = time.monotonic() + DURATION
    limit = workers + 10
    conn = aiohttp.TCPConnector(limit=limit, limit_per_host=limit)
    async with aiohttp.ClientSession(connector=conn) as session:
        tasks = [
            asyncio.create_task(worker_upload(session, stats, stop_at))
            for _ in range(workers)
        ]
        await asyncio.gather(*tasks)
    return stats.summary()


async def main():
    results = {
        "meta": {
            "proxy": PROXY,
            "upload_url": UPLOAD_URL,
            "upload_bytes": UPLOAD_BYTES,
            "duration_s": DURATION,
        },
        "levels": [],
    }

    for n in LEVELS:
        print(f"\n==> Upload-only: {n} workers, {DURATION}s", flush=True)
        level = await run_level(n)
        results["levels"].append(level)
        print(
            f"  ok={level['ok']} fail={level['fail']} success={level['success_pct']}% "
            f"ops/s={level['ops_per_s']} p50={level['latency_ms']['p50']}ms "
            f"p95={level['latency_ms']['p95']}ms Mbps={level['throughput_mbps']}",
            flush=True,
        )
        await asyncio.sleep(5)

    out_json = os.path.join(OUT_DIR, "results.json")
    out_md = os.path.join(OUT_DIR, "REPORT.md")
    with open(out_json, "w") as f:
        json.dump(results, f, indent=2)

    lines = [
        "# Upload-only load test",
        "",
        f"- Proxy: `{PROXY}`",
        f"- Upload: `{UPLOAD_URL}` ({UPLOAD_BYTES // 1024} KiB body)",
        f"- Duration per level: **{DURATION}s**",
        "",
        "| Workers | OK | Fail | Success % | ops/s | p50 ms | p95 ms | Mbps |",
        "|--------:|---:|-----:|----------:|------:|-------:|-------:|-----:|",
    ]
    for level in results["levels"]:
        lat = level["latency_ms"]
        lines.append(
            f"| {level['workers']} | {level['ok']} | {level['fail']} | {level['success_pct']}% | "
            f"{level['ops_per_s']} | {lat['p50'] or '-'} | {lat['p95'] or '-'} | {level['throughput_mbps']} |"
        )
    lines.append("")

    with open(out_md, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"\nWrote {out_json}\nWrote {out_md}")


asyncio.run(main())
PY

echo ""
echo "Upload-only test complete: $OUT_DIR"
