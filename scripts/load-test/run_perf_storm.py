#!/usr/bin/env python3
"""Aggressive HA gateway + DLP load storm with Prometheus telemetry capture."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
REPORT_PATH = ROOT / "docs" / "performance_load_report.md"

# Defaults aligned with UAT fleet (socat :8000→8010, HAProxy :80)
DEFAULT_PROXY = os.getenv("PERF_PROXY_URL", "http://127.0.0.1:80")
DEFAULT_DLP = os.getenv("PERF_DLP_URL", "http://127.0.0.1:8000/api/admin/dlp/classify")
DEFAULT_METRICS = os.getenv("PERF_METRICS_URL", "http://127.0.0.1:8010/metrics")
DEFAULT_WHITELIST_HOST = os.getenv("PERF_ALLOW_HOST", "www.google.com")

WORKERS = int(os.getenv("PERF_WORKERS", "12"))
CONCURRENCY = int(os.getenv("PERF_CONCURRENCY", "400"))
DURATION_SEC = float(os.getenv("PERF_DURATION_SEC", "30"))


@dataclass
class PhaseResult:
    name: str
    duration_sec: float
    total_requests: int
    successes: int
    errors: int
    status_histogram: dict[int, int] = field(default_factory=dict)
    latencies_ms: list[float] = field(default_factory=list)

    @property
    def rps(self) -> float:
        return self.total_requests / self.duration_sec if self.duration_sec else 0.0

    def percentile(self, p: float) -> float:
        if not self.latencies_ms:
            return 0.0
        sorted_lat = sorted(self.latencies_ms)
        idx = min(len(sorted_lat) - 1, int(round((p / 100.0) * (len(sorted_lat) - 1))))
        return sorted_lat[idx]

    @property
    def mean_ms(self) -> float:
        return statistics.mean(self.latencies_ms) if self.latencies_ms else 0.0


def _mint_jwt(*, tenant_id: str = "t-acme", roles: list[str] | None = None) -> str:
    os.environ.setdefault("JWT_PRIVATE_KEY_PATH", str(ROOT / "config" / "jwt" / "private.pem.example"))
    from sidecar.app.jwt_tokens import issue_access_token

    return issue_access_token(
        sub="perf-storm-worker",
        tenant_id=tenant_id,
        roles=roles or ["policy_editor"],
    )


def _build_dlp_payload() -> bytes:
    """Heavy text block with PAN buried deep (line ~180)."""
    lines = []
    for i in range(220):
        if i == 179:
            lines.append(
                "CONFIDENTIAL_EXPORT batch=%d ref=ACME-EMP-9821-XF note=%s PAN=4111111111111111 tail=END"
                % (i, "x" * 64)
            )
        else:
            lines.append(
                "ROW_%04d %s payload=%s"
                % (i, "alpha_numeric_mix_2026", ("Z" * 48 + str(i * 7919))[:96])
            )
    return "\n".join(lines).encode("utf-8")


def _parse_prometheus_histogram(text: str, name: str) -> dict[str, Any]:
    """Extract histogram bucket counts + sum/count for a metric name."""
    buckets: dict[str, float] = {}
    total_sum = 0.0
    total_count = 0.0
    for line in text.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        if line.startswith(f"{name}_bucket{{"):
            # le="0.005" value
            le = line.split('le="')[1].split('"')[0]
            val = float(line.rsplit(" ", 1)[1])
            buckets[le] = val
        elif line.startswith(f"{name}_sum{{") or line.startswith(f"{name}_sum "):
            total_sum = float(line.rsplit(" ", 1)[1])
        elif line.startswith(f"{name}_count{{") or line.startswith(f"{name}_count "):
            total_count = float(line.rsplit(" ", 1)[1])
    return {"buckets": buckets, "sum": total_sum, "count": total_count}


def _parse_gauge(text: str, name: str) -> float | None:
    for line in text.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        if line.startswith(name + " ") or line.startswith(name + "{"):
            return float(line.rsplit(" ", 1)[1])
    return None


async def _fetch_metrics(session: Any) -> dict[str, Any]:
    import aiohttp

    async with session.get(DEFAULT_METRICS, timeout=aiohttp.ClientTimeout(total=10)) as resp:
        text = await resp.text()
    return {
        "status": resp.status,
        "histogram": _parse_prometheus_histogram(text, "swg_dlp_scan_duration_seconds"),
        "queue_backpressure": _parse_gauge(text, "swg_dlp_active_queue_backpressure"),
        "raw_excerpt": "\n".join(
            ln for ln in text.splitlines() if "swg_dlp" in ln and not ln.startswith("#")
        )[:2000],
    }


async def _run_phase_whitelist(session: Any, stop_at: float) -> PhaseResult:
    import aiohttp

    result = PhaseResult(name="Phase 1 — Wasm whitelist fast-path", duration_sec=DURATION_SEC, total_requests=0, successes=0, errors=0)
    sem = asyncio.Semaphore(CONCURRENCY)
    headers = {"Host": DEFAULT_WHITELIST_HOST, "User-Agent": "SWG-PerfStorm/1.0"}

    async def one_request() -> None:
        nonlocal result
        async with sem:
            if time.perf_counter() >= stop_at:
                return
            t0 = time.perf_counter()
            try:
                async with session.get(
                    DEFAULT_PROXY,
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=45),
                    allow_redirects=False,
                ) as resp:
                    await resp.read()
                    ms = (time.perf_counter() - t0) * 1000.0
                    result.latencies_ms.append(ms)
                    result.total_requests += 1
                    result.status_histogram[resp.status] = result.status_histogram.get(resp.status, 0) + 1
                    if 200 <= resp.status < 400:
                        result.successes += 1
                    else:
                        result.errors += 1
            except Exception:
                ms = (time.perf_counter() - t0) * 1000.0
                result.latencies_ms.append(ms)
                result.total_requests += 1
                result.errors += 1
                result.status_histogram[0] = result.status_histogram.get(0, 0) + 1

    async def worker(_wid: int) -> None:
        while time.perf_counter() < stop_at:
            await one_request()
            await asyncio.sleep(0)

    t_start = time.perf_counter()
    stop_at = t_start + DURATION_SEC
    await asyncio.gather(*[worker(i) for i in range(WORKERS)])
    result.duration_sec = time.perf_counter() - t_start
    return result


async def _run_phase_dlp(session: Any, jwt: str, payload: bytes, stop_at: float) -> PhaseResult:
    import aiohttp

    result = PhaseResult(name="Phase 2 — DLP sliding-window classify", duration_sec=DURATION_SEC, total_requests=0, successes=0, errors=0)
    sem = asyncio.Semaphore(CONCURRENCY)
    headers = {"Authorization": f"Bearer {jwt}"}

    async def one_request() -> None:
        nonlocal result
        async with sem:
            if time.perf_counter() >= stop_at:
                return
            t0 = time.perf_counter()
            form = aiohttp.FormData()
            form.add_field("file", payload, filename="perf_export.txt", content_type="text/plain")
            try:
                async with session.post(
                    DEFAULT_DLP,
                    data=form,
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=60),
                ) as resp:
                    body = await resp.read()
                    ms = (time.perf_counter() - t0) * 1000.0
                    result.latencies_ms.append(ms)
                    result.total_requests += 1
                    result.status_histogram[resp.status] = result.status_histogram.get(resp.status, 0) + 1
                    if resp.status in (403, 200, 202):
                        result.successes += 1
                    else:
                        result.errors += 1
                    _ = body[:64]
            except Exception:
                ms = (time.perf_counter() - t0) * 1000.0
                result.latencies_ms.append(ms)
                result.total_requests += 1
                result.errors += 1
                result.status_histogram[0] = result.status_histogram.get(0, 0) + 1

    async def worker(_wid: int) -> None:
        while time.perf_counter() < stop_at:
            await one_request()
            await asyncio.sleep(0)

    t_start = time.perf_counter()
    stop_at = t_start + DURATION_SEC
    await asyncio.gather(*[worker(i) for i in range(WORKERS)])
    result.duration_sec = time.perf_counter() - t_start
    return result


def _redis_stream_len() -> int | None:
    try:
        pw = os.getenv("REDIS_PASSWORD", "")
        if Path(ROOT / ".env").is_file():
            for line in Path(ROOT / ".env").read_text(encoding="utf-8").splitlines():
                if line.startswith("REDIS_PASSWORD="):
                    pw = line.split("=", 1)[1].strip()
        cmd = [
            "docker",
            "exec",
            "swg-project-redis-1",
            "redis-cli",
        ]
        if pw:
            cmd.extend(["-a", pw])
        cmd.extend(["XLEN", "swg:dlp:jobs"])
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        if out.returncode == 0:
            return int(out.stdout.strip())
    except Exception:
        pass
    return None


def _format_phase_table(r: PhaseResult) -> str:
    return f"""| Metric | Value |
|--------|-------|
| Duration | {r.duration_sec:.2f} s |
| Total requests | {r.total_requests:,} |
| Successful | {r.successes:,} |
| Errors | {r.errors:,} |
| **RPS** | **{r.rps:,.1f}** |
| Mean latency | {r.mean_ms:.2f} ms |
| **p50** | **{r.percentile(50):.2f} ms** |
| **p95** | **{r.percentile(95):.2f} ms** |
| **p99** | **{r.percentile(99):.2f} ms** |
| Max | {max(r.latencies_ms) if r.latencies_ms else 0:.2f} ms |
| Status codes | `{json.dumps(r.status_histogram)}` |
"""


def _write_report(
    *,
    phase1: PhaseResult,
    phase2: PhaseResult,
    metrics_before: dict[str, Any],
    metrics_mid: dict[str, Any],
    metrics_after: dict[str, Any],
    redis_jobs: dict[str, int | None],
) -> None:
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    content = f"""# Performance Load Storm Report

**Generated:** {ts}  
**Target build:** `v3.0.0-GA` on `main`  
**Harness:** `scripts/load-test/run_perf_storm.py`  
**Fleet:** HAProxy :80 → Envoy Wasm → sidecar-a/b (400 concurrent / 12 workers / 30 s per phase)

---

## Configuration

| Parameter | Value |
|-----------|-------|
| Workers | {WORKERS} |
| Max concurrent connections | {CONCURRENCY} |
| Phase duration | {DURATION_SEC} s |
| Whitelist target | `{DEFAULT_PROXY}` Host: `{DEFAULT_WHITELIST_HOST}` |
| DLP target | `{DEFAULT_DLP}` |
| Metrics scrape | `{DEFAULT_METRICS}` |

---

## Phase 1 — Wasm Whitelist Fast-Path (HAProxy ingress)

{_format_phase_table(phase1)}

**Interpretation:** Measures end-to-end HA mesh overhead for allow-listed corporate browsing. Sub-millisecond Wasm **filter-only** time is embedded inside total proxy RTT (includes sidecar classify + upstream fetch when L1 bloom misses).

---

## Phase 2 — DLP Sliding-Window Classify Storm

{_format_phase_table(phase2)}

**Payload profile:** 220-line alphanumeric export (~{len(_build_dlp_payload()):,} bytes) with Luhn-valid PAN `4111111111111111` at line 180.  
**Expected verdict:** HTTP **403** + `X-SWG-DLP: BLOCK_VIOLATION` on sync fast-path.

---

## Prometheus Telemetry

### Scrape timeline

| When | HTTP | Queue backpressure gauge | Histogram count (cumulative) |
|------|------|--------------------------|------------------------------|
| Before storm | {metrics_before.get('status')} | {metrics_before.get('queue_backpressure')} | {metrics_before.get('histogram', {}).get('count', 0)} |
| Mid-storm (Phase 2 active) | {metrics_mid.get('status')} | {metrics_mid.get('queue_backpressure')} | {metrics_mid.get('histogram', {}).get('count', 0)} |
| After storm | {metrics_after.get('status')} | {metrics_after.get('queue_backpressure')} | {metrics_after.get('histogram', {}).get('count', 0)} |

### Histogram delta (scan duration)

| | Sum (s) | Count |
|---|---------|-------|
| Before | {metrics_before.get('histogram', {}).get('sum', 0):.4f} | {metrics_before.get('histogram', {}).get('count', 0):.0f} |
| After | {metrics_after.get('histogram', {}).get('sum', 0):.4f} | {metrics_after.get('histogram', {}).get('count', 0):.0f} |
| **Δ during storm** | **{(metrics_after.get('histogram', {}).get('sum', 0) - metrics_before.get('histogram', {}).get('sum', 0)):.4f}** | **{(metrics_after.get('histogram', {}).get('count', 0) - metrics_before.get('histogram', {}).get('count', 0)):.0f}** |

### Bucket distribution (after storm)

```text
{json.dumps(metrics_after.get('histogram', {}).get('buckets', {}), indent=2)}
```

### Redis stream depth (`swg:dlp:jobs`)

| When | XLEN |
|------|------|
| Before | {redis_jobs.get('before')} |
| Mid | {redis_jobs.get('mid')} |
| After | {redis_jobs.get('after')} |

---

## Executive Summary

| Phase | RPS | p50 | p95 | p99 | Degradation signal |
|-------|-----|-----|-----|-----|-------------------|
| Whitelist allow | {phase1.rps:.1f} | {phase1.percentile(50):.1f} ms | {phase1.percentile(95):.1f} ms | {phase1.percentile(99):.1f} ms | {phase1.errors} errors ({100*phase1.errors/max(1,phase1.total_requests):.1f}%) |
| DLP classify | {phase2.rps:.1f} | {phase2.percentile(50):.1f} ms | {phase2.percentile(95):.1f} ms | {phase2.percentile(99):.1f} ms | Queue lag: {metrics_after.get('queue_backpressure')} |

---

*Report auto-generated by perf storm harness.*
"""
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(content, encoding="utf-8")
    print(f"Wrote {REPORT_PATH}")


async def _main_async() -> int:
    try:
        import aiohttp
    except ImportError:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "aiohttp", "-q"])
        import aiohttp

    jwt = _mint_jwt()
    payload = _build_dlp_payload()
    connector = aiohttp.TCPConnector(limit=CONCURRENCY, limit_per_host=CONCURRENCY, ttl_dns_cache=300)
    timeout = aiohttp.ClientTimeout(total=60)

    print(f"=== PERF STORM v3.0.0-GA === workers={WORKERS} concurrency={CONCURRENCY} duration={DURATION_SEC}s")
    print(f"Phase 1 target: {DEFAULT_PROXY} Host={DEFAULT_WHITELIST_HOST}")
    print(f"Phase 2 target: {DEFAULT_DLP}")

    async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
        metrics_before = await _fetch_metrics(session)
        redis_before = _redis_stream_len()

        print("\n--- Phase 1: whitelist storm ---")
        phase1 = await _run_phase_whitelist(session, stop_at=time.perf_counter() + DURATION_SEC)
        print(
            f"Phase 1 done: {phase1.total_requests} reqs, {phase1.rps:.1f} RPS, "
            f"p50={phase1.percentile(50):.1f}ms p99={phase1.percentile(99):.1f}ms"
        )

        print("\n--- Phase 2: DLP classify storm ---")
        mid_task = asyncio.create_task(asyncio.sleep(DURATION_SEC / 2))
        dlp_task = asyncio.create_task(
            _run_phase_dlp(session, jwt, payload, stop_at=time.perf_counter() + DURATION_SEC)
        )
        await mid_task
        metrics_mid = await _fetch_metrics(session)
        redis_mid = _redis_stream_len()
        phase2 = await dlp_task
        print(
            f"Phase 2 done: {phase2.total_requests} reqs, {phase2.rps:.1f} RPS, "
            f"p50={phase2.percentile(50):.1f}ms p99={phase2.percentile(99):.1f}ms"
        )

        metrics_after = await _fetch_metrics(session)
        redis_after = _redis_stream_len()

    _write_report(
        phase1=phase1,
        phase2=phase2,
        metrics_before=metrics_before,
        metrics_mid=metrics_mid,
        metrics_after=metrics_after,
        redis_jobs={"before": redis_before, "mid": redis_mid, "after": redis_after},
    )

    summary = {
        "phase1_rps": round(phase1.rps, 2),
        "phase1_p99_ms": round(phase1.percentile(99), 2),
        "phase2_rps": round(phase2.rps, 2),
        "phase2_p99_ms": round(phase2.percentile(99), 2),
        "queue_backpressure": metrics_after.get("queue_backpressure"),
    }
    print(json.dumps(summary, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="SWG HA + DLP performance load storm")
    parser.parse_args()
    return asyncio.run(_main_async())


if __name__ == "__main__":
    raise SystemExit(main())
