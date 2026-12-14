#!/usr/bin/env bash
# W4-A06: set EXPECT_BLOCKS=1 to treat HTTP 403 as expected-deny (not failure).
# Optional EXPECT_BLOCK_CODES default 403.
# Mixed load: ping + download + streaming + upload concurrently through SWG proxy.
#
#   ./scripts/load-test/lab-load-test-mixed.sh
#   PROXY_URL=http://127.0.0.1:80 DURATION=45 USER_LEVELS="50 100" ./scripts/load-test/lab-load-test-mixed.sh
#   RECORD_REQUESTS=1 COMPONENT_PROFILE=1 ./scripts/load-test/lab-load-test-mixed.sh
set -euo pipefail

# W4-A06 expected-deny helper
EXPECT_BLOCKS="${EXPECT_BLOCKS:-0}"
EXPECT_BLOCK_CODES="${EXPECT_BLOCK_CODES:-403}"
is_expected_block() {
  local code="$1"
  [[ "${EXPECT_BLOCKS}" == "1" ]] || return 1
  [[ ",${EXPECT_BLOCK_CODES}," == *",${code},"* ]] || return 1
  return 0
}

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROXY_URL="${PROXY_URL:-http://127.0.0.1:80}"
PING_HOST="${PING_HOST:-8.8.8.8}"
INCLUDE_PING="${INCLUDE_PING:-0}"
THINK_MIN="${THINK_MIN:-2}"
THINK_MAX="${THINK_MAX:-5}"
DOWNLOAD_URL="${DOWNLOAD_URL:-http://sidecar-a:8000/lab/benchmark/bytes/1048576}"
STREAM_URL="${STREAM_URL:-http://sidecar-a:8000/lab/benchmark/stream/524288}"
UPLOAD_URL="${UPLOAD_URL:-http://sidecar-a:8000/lab/benchmark/upload}"
UPLOAD_BYTES="${UPLOAD_BYTES:-65536}"
DURATION="${DURATION:-45}"
USER_LEVELS="${USER_LEVELS:-50 100 200}"
OUT_DIR="${OUT_DIR:-${ROOT}/benchmark-results/lab-mixed-$(date +%Y%m%d-%H%M%S)}"
RECORD_REQUESTS="${RECORD_REQUESTS:-0}"
COMPONENT_PROFILE="${COMPONENT_PROFILE:-0}"
COMPONENT_SAMPLE_SEC="${COMPONENT_SAMPLE_SEC:-5}"

mkdir -p "$OUT_DIR"
chmod +x "${ROOT}/scripts/load-test/lab-component-profiler.sh" 2>/dev/null || true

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

export PROXY_URL PING_HOST INCLUDE_PING THINK_MIN THINK_MAX DOWNLOAD_URL STREAM_URL UPLOAD_URL UPLOAD_BYTES DURATION USER_LEVELS RECORD_REQUESTS COMPONENT_PROFILE COMPONENT_SAMPLE_SEC
export ROOT

"$PYTHON" - "$OUT_DIR" <<'PY'
import asyncio
import json
import os
import random
import re
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Optional

try:
    import aiohttp
except ImportError:
    print("ERROR: aiohttp not available", file=sys.stderr)
    sys.exit(1)

OUT_DIR = sys.argv[1]
PROXY = os.environ.get("PROXY_URL", "http://127.0.0.1:80")
PING_HOST = os.environ.get("PING_HOST", "8.8.8.8")
INCLUDE_PING = os.environ.get("INCLUDE_PING", "0").lower() in ("1", "true", "yes")
THINK_MIN = float(os.environ.get("THINK_MIN", "2"))
THINK_MAX = float(os.environ.get("THINK_MAX", "5"))
DOWNLOAD_URL = os.environ.get(
    "DOWNLOAD_URL", "http://sidecar-a:8000/lab/benchmark/bytes/1048576"
)
STREAM_URL = os.environ.get(
    "STREAM_URL", "http://sidecar-a:8000/lab/benchmark/stream/524288"
)
UPLOAD_URL = os.environ.get("UPLOAD_URL", "http://sidecar-a:8000/lab/benchmark/upload")
UPLOAD_BYTES = int(os.environ.get("UPLOAD_BYTES", "65536"))
def _status_ok(status: int) -> bool:
    if 200 <= status < 400:
        return True
    if os.environ.get("EXPECT_BLOCKS", "0") == "1":
        codes = {
            c.strip()
            for c in os.environ.get("EXPECT_BLOCK_CODES", "403").split(",")
            if c.strip()
        }
        if str(status) in codes:
            return True
    return False

DURATION = int(os.environ.get("DURATION", "45"))
LEVELS = [int(x) for x in os.environ.get("USER_LEVELS", "50 100 200").split()]
RECORD_REQUESTS = os.environ.get("RECORD_REQUESTS", "0").lower() in ("1", "true", "yes")
COMPONENT_PROFILE = os.environ.get("COMPONENT_PROFILE", "0").lower() in ("1", "true", "yes")
COMPONENT_SAMPLE_SEC = int(os.environ.get("COMPONENT_SAMPLE_SEC", "5"))
ROOT = os.environ.get("ROOT", os.path.dirname(OUT_DIR))
_upload_pace_ms = os.environ.get("UPLOAD_PACE_MS", "")
if _upload_pace_ms:
    UPLOAD_PACE_SEC = float(_upload_pace_ms) / 1000
elif THINK_MIN > 0 or THINK_MAX > 0:
    UPLOAD_PACE_SEC = 0.0
elif "lab/benchmark" in UPLOAD_URL:
    UPLOAD_PACE_SEC = 0.05
else:
    UPLOAD_PACE_SEC = 0.0
CHUNK = 8192
PING_RE = re.compile(r"time[=<]([\d.]+)\s*ms", re.I)
_request_seq = 0


def _next_req_id() -> int:
    global _request_seq
    _request_seq += 1
    return _request_seq


def _header_get(headers, name: str) -> str:
    if not headers:
        return ""
    for k, v in headers.items():
        if k.lower() == name.lower():
            return v
    return ""


def _record_request(
    fh,
    *,
    workload: str,
    ok: bool,
    latency_ms: float,
    nbytes: int = 0,
    err: str = "",
    status: int | None = None,
    headers=None,
):
    if fh is None:
        return
    row = {
        "id": _next_req_id(),
        "ts": datetime.now(timezone.utc).isoformat(),
        "ts_epoch": time.time(),
        "workload": workload,
        "ok": ok,
        "latency_ms": round(latency_ms, 3),
        "bytes": nbytes,
        "status": status,
        "error": err or None,
        "server_timing": _header_get(headers, "server-timing") or None,
        "envoy_upstream_ms": _header_get(headers, "x-envoy-upstream-service-time") or None,
        "request_id": _header_get(headers, "x-request-id") or None,
    }
    fh.write(json.dumps(row, separators=(",", ":")) + "\n")
    fh.flush()


async def think_sleep() -> None:
    if THINK_MIN <= 0 and THINK_MAX <= 0:
        return
    lo = min(THINK_MIN, THINK_MAX)
    hi = max(THINK_MIN, THINK_MAX)
    if hi <= 0:
        return
    await asyncio.sleep(random.uniform(lo, hi))


@dataclass
class RunStats:
    workload: str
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

    def summary(self, total_workers: int) -> dict:
        total = self.ok + self.fail
        l = sorted(self.latencies_ms)
        pct = lambda p: l[int(len(l) * p / 100)] if l else None
        mbps = (self.bytes_total * 8 / 1_000_000 / DURATION) if DURATION else 0
        return {
            "workload": self.workload,
            "workers": self.workers,
            "share_pct": round(100 * self.workers / total_workers, 1) if total_workers else 0,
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


def split_workers(total: int) -> dict:
    if INCLUDE_PING:
        keys = ["ping", "download", "stream", "upload"]
    else:
        keys = ["download", "stream", "upload"]
    base = total // len(keys)
    rem = total % len(keys)
    counts = {k: 0 for k in ("ping", "download", "stream", "upload")}
    for k in keys:
        counts[k] = base
    for k in keys[:rem]:
        counts[k] += 1
    return counts


async def worker_ping(stats: RunStats, stop_at: float):
    while time.monotonic() < stop_at:
        t0 = time.perf_counter()
        try:
            proc = await asyncio.create_subprocess_exec(
                "ping", "-c", "1", "-W", "3", PING_HOST,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
            text = stdout.decode(errors="replace")
            ms: Optional[float] = None
            m = PING_RE.search(text)
            if m:
                ms = float(m.group(1))
            ok = proc.returncode == 0
            latency = ms if ms is not None else (time.perf_counter() - t0) * 1000
            stats.record(ok, latency, err="ping_fail" if not ok else "")
        except Exception as e:
            stats.record(False, (time.perf_counter() - t0) * 1000, err=type(e).__name__)
        await asyncio.sleep(0.05)


async def worker_download(session: aiohttp.ClientSession, stats: RunStats, stop_at: float, req_fh):
    await asyncio.sleep(random.uniform(0, 2))
    while time.monotonic() < stop_at:
        t0 = time.perf_counter()
        try:
            async with session.get(
                DOWNLOAD_URL,
                proxy=PROXY,
                timeout=aiohttp.ClientTimeout(total=180, sock_read=120),
            ) as resp:
                data = await resp.read()
                ok = _status_ok(resp.status) and len(data) > 0
                lat = (time.perf_counter() - t0) * 1000
                stats.record(ok, lat, len(data), f"http_{resp.status}" if not ok else "")
                _record_request(
                    req_fh, workload="download", ok=ok, latency_ms=lat, nbytes=len(data),
                    err=f"http_{resp.status}" if not ok else "", status=resp.status, headers=resp.headers,
                )
        except Exception as e:
            lat = (time.perf_counter() - t0) * 1000
            stats.record(False, lat, err=type(e).__name__)
            _record_request(req_fh, workload="download", ok=False, latency_ms=lat, err=type(e).__name__)
            await asyncio.sleep(0.05)
        await think_sleep()


async def worker_stream(session: aiohttp.ClientSession, stats: RunStats, stop_at: float, req_fh):
    await asyncio.sleep(random.uniform(0, 2))
    while time.monotonic() < stop_at:
        t0 = time.perf_counter()
        nbytes = 0
        resp_headers = None
        try:
            async with session.get(
                STREAM_URL,
                proxy=PROXY,
                timeout=aiohttp.ClientTimeout(total=180, sock_read=120),
            ) as resp:
                resp_headers = resp.headers
                if resp.status != 200 and not _status_ok(resp.status):
                    lat = (time.perf_counter() - t0) * 1000
                    stats.record(False, lat, err=f"http_{resp.status}")
                    _record_request(req_fh, workload="stream", ok=False, latency_ms=lat, err=f"http_{resp.status}", status=resp.status, headers=resp_headers)
                    await asyncio.sleep(0.05)
                    continue
                async for chunk in resp.content.iter_chunked(CHUNK):
                    nbytes += len(chunk)
                    await asyncio.sleep(divmod(CHUNK, 65536)[0] * 0.001 + 0.002)
                lat = (time.perf_counter() - t0) * 1000
                stats.record(True, lat, nbytes)
                _record_request(req_fh, workload="stream", ok=True, latency_ms=lat, nbytes=nbytes, status=resp.status, headers=resp_headers)
        except Exception as e:
            lat = (time.perf_counter() - t0) * 1000
            stats.record(False, lat, nbytes, type(e).__name__)
            _record_request(req_fh, workload="stream", ok=False, latency_ms=lat, nbytes=nbytes, err=type(e).__name__, headers=resp_headers)
            await asyncio.sleep(0.05)
        await think_sleep()


async def worker_upload(session: aiohttp.ClientSession, stats: RunStats, stop_at: float, req_fh):
    payload = os.urandom(UPLOAD_BYTES)
    await asyncio.sleep(random.uniform(0, 2))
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
                ok = _status_ok(resp.status) and len(body) > 0
                lat = (time.perf_counter() - t0) * 1000
                stats.record(ok, lat, len(payload), f"http_{resp.status}" if not ok else "")
                _record_request(
                    req_fh, workload="upload", ok=ok, latency_ms=lat, nbytes=len(payload),
                    err=f"http_{resp.status}" if not ok else "", status=resp.status, headers=resp.headers,
                )
        except Exception as e:
            lat = (time.perf_counter() - t0) * 1000
            stats.record(False, lat, err=type(e).__name__)
            _record_request(req_fh, workload="upload", ok=False, latency_ms=lat, err=type(e).__name__)
            await asyncio.sleep(0.05)
        if UPLOAD_PACE_SEC > 0:
            await asyncio.sleep(UPLOAD_PACE_SEC)
        await think_sleep()


async def run_mixed(total_users: int):
    split = split_workers(total_users)
    stats_map = {k: RunStats(workload=k, workers=v) for k, v in split.items()}
    stop_at = time.monotonic() + DURATION
    per_type = max(split.values())
    limit = per_type + 100
    tasks = []

    level_dir = os.path.join(OUT_DIR, f"level-{total_users}")
    os.makedirs(level_dir, exist_ok=True)
    req_fh = open(os.path.join(level_dir, "requests.jsonl"), "w") if RECORD_REQUESTS else None

    profiler = None
    if COMPONENT_PROFILE:
        prof_script = os.path.join(ROOT, "scripts", "lab-component-profiler.sh")
        profiler = subprocess.Popen(
            ["bash", prof_script, level_dir, str(DURATION + 5), str(COMPONENT_SAMPLE_SEC)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    try:
        for _ in range(split["ping"]):
            tasks.append(asyncio.create_task(worker_ping(stats_map["ping"], stop_at)))

        conn_dl = aiohttp.TCPConnector(limit=limit, limit_per_host=limit)
        conn_st = aiohttp.TCPConnector(limit=limit, limit_per_host=limit)
        conn_up = aiohttp.TCPConnector(limit=limit, limit_per_host=limit)

        async with aiohttp.ClientSession(connector=conn_dl) as session_dl, \
                   aiohttp.ClientSession(connector=conn_st) as session_st, \
                   aiohttp.ClientSession(connector=conn_up) as session_up:
            for _ in range(split["download"]):
                tasks.append(asyncio.create_task(worker_download(session_dl, stats_map["download"], stop_at, req_fh)))
            for _ in range(split["stream"]):
                tasks.append(asyncio.create_task(worker_stream(session_st, stats_map["stream"], stop_at, req_fh)))
            for _ in range(split["upload"]):
                tasks.append(asyncio.create_task(worker_upload(session_up, stats_map["upload"], stop_at, req_fh)))
            await asyncio.gather(*tasks)
    finally:
        if req_fh is not None:
            req_fh.close()
        if profiler is not None:
            try:
                profiler.wait(timeout=DURATION + 30)
            except subprocess.TimeoutExpired:
                profiler.kill()

    return {
        "total_workers": total_users,
        "worker_split": split,
        "level_dir": level_dir,
        "workloads": [stats_map[k].summary(total_users) for k in ("ping", "download", "stream", "upload")],
    }


async def main():
    results = {
        "meta": {
            "proxy": PROXY,
            "ping_host": PING_HOST,
            "download_url": DOWNLOAD_URL,
            "stream_url": STREAM_URL,
            "upload_url": UPLOAD_URL,
            "upload_bytes": UPLOAD_BYTES,
            "duration_s": DURATION,
            "include_ping": INCLUDE_PING,
            "think_time_s": [THINK_MIN, THINK_MAX],
            "record_requests": RECORD_REQUESTS,
            "component_profile": COMPONENT_PROFILE,
            "note": "HTTP workloads use PROXY. ICMP ping optional (INCLUDE_PING=1).",
        },
        "levels": [],
    }

    for n in LEVELS:
        wl = "ping+download+stream+upload" if INCLUDE_PING else "download+stream+upload"
        print(f"\n==> Mixed load: {n} workers ({wl}), {DURATION}s", flush=True)
        level = await run_mixed(n)
        results["levels"].append(level)
        for w in level["workloads"]:
            if w["workers"] == 0:
                continue
            print(
                f"  {w['workload']:8s} workers={w['workers']:3d} ok={w['ok']:4d} fail={w['fail']:3d} "
                f"ops/s={w['ops_per_s']:5.1f} p50={w['latency_ms']['p50']}ms p95={w['latency_ms']['p95']}ms "
                f"Mbps={w['throughput_mbps']}",
                flush=True,
            )
        await asyncio.sleep(12)

    out_json = os.path.join(OUT_DIR, "results.json")
    out_md = os.path.join(OUT_DIR, "REPORT.md")
    with open(out_json, "w") as f:
        json.dump(results, f, indent=2)

    lines = [
        "# Mixed load test — download + stream + upload (concurrent)",
        "",
        f"- Proxy: `{PROXY}`",
        f"- Include ICMP ping: **{INCLUDE_PING}**" + (f" (target `{PING_HOST}`)" if INCLUDE_PING else ""),
        f"- Think time between actions: **{THINK_MIN}–{THINK_MAX}s**",
        f"- Download: `{DOWNLOAD_URL}`",
        f"- Stream: `{STREAM_URL}`",
        f"- Upload: `{UPLOAD_URL}` ({UPLOAD_BYTES // 1024} KiB body)",
        f"- Duration per level: **{DURATION}s**",
        "",
    ]
    for level in results["levels"]:
        n = level["total_workers"]
        split = level["worker_split"]
        if INCLUDE_PING:
            hdr = f"{split['ping']} ping / {split['download']} dl / {split['stream']} stream / {split['upload']} up"
        else:
            hdr = f"{split['download']} dl / {split['stream']} stream / {split['upload']} up"
        lines += [
            f"## {n} total workers ({hdr})",
            "",
            "| Workload | Workers | OK | Fail | Success % | ops/s | p50 ms | p95 ms | Mbps |",
            "|----------|--------:|---:|-----:|----------:|------:|-------:|-------:|-----:|",
        ]
        for w in level["workloads"]:
            if w["workers"] == 0:
                continue
            lat = w["latency_ms"]
            lines.append(
                f"| {w['workload']} | {w['workers']} | {w['ok']} | {w['fail']} | {w['success_pct']}% | "
                f"{w['ops_per_s']} | {lat['p50'] or '-'} | {lat['p95'] or '-'} | {w['throughput_mbps']} |"
            )
        lines.append("")

    with open(out_md, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"\nWrote {out_json}\nWrote {out_md}")

    if RECORD_REQUESTS or COMPONENT_PROFILE:
        report_py = os.path.join(ROOT, "scripts", "lab-load-test-timing-report.py")
        if os.path.isfile(report_py):
            subprocess.run([sys.executable, report_py, OUT_DIR], check=False)


asyncio.run(main())
PY

if [[ "${RECORD_REQUESTS}" == "1" || "${COMPONENT_PROFILE}" == "1" ]]; then
  if [[ -f "${OUT_DIR}/TIMING-REPORT.md" ]]; then
    echo ""
    echo "Timing report: ${OUT_DIR}/TIMING-REPORT.md"
    echo "Per-request log: ${OUT_DIR}/level-*/requests.jsonl"
  fi
fi

echo ""
echo "Mixed load test complete: $OUT_DIR"
