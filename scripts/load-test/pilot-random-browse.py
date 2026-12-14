#!/usr/bin/env python3
"""Fetch a random public website every N seconds through the SWG HTTP proxy."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import signal
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    import aiohttp
except ImportError:
    print("ERROR: pip install aiohttp", file=sys.stderr)
    sys.exit(1)

STOP = False


def _handle_stop(*_args: Any) -> None:
    global STOP
    STOP = True


@dataclass
class Stats:
    ok: int = 0
    fail: int = 0
    lat_ms: list[float] = field(default_factory=list)
    codes: dict[str, int] = field(default_factory=dict)
    last_url: str = ""
    last_code: int = 0

    def record(self, ok: bool, code: int, lat: float, url: str) -> None:
        self.last_url = url
        self.last_code = code
        if ok:
            self.ok += 1
            self.lat_ms.append(lat)
        else:
            self.fail += 1
        self.codes[str(code)] = self.codes.get(str(code), 0) + 1

    def snapshot(self) -> dict[str, Any]:
        l = sorted(self.lat_ms[-200:])
        p95 = l[int(len(l) * 0.95)] if len(l) >= 10 else (l[-1] if l else None)
        total = self.ok + self.fail
        return {
            "ok": self.ok,
            "fail": self.fail,
            "total": total,
            "success_pct": round(100 * self.ok / total, 1) if total else 0,
            "p95_ms": round(p95, 1) if p95 is not None else None,
            "top_codes": dict(sorted(self.codes.items(), key=lambda x: -x[1])[:6]),
            "last_url": self.last_url,
            "last_code": self.last_code,
        }


def load_sites(path: Path) -> list[str]:
    sites: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line.startswith(("http://", "https://")):
            sites.append(line)
    if not sites:
        raise SystemExit(f"no sites in {path}")
    return sites


async def fetch_one(
    session: aiohttp.ClientSession,
    url: str,
    proxy: str,
    stats: Stats,
    timeout_s: float,
) -> None:
    host = urlparse(url).hostname or "?"
    t0 = time.perf_counter()
    code = 0
    try:
        async with session.get(
            url,
            proxy=proxy,
            timeout=aiohttp.ClientTimeout(total=timeout_s),
            allow_redirects=True,
        ) as resp:
            await resp.read()
            code = resp.status
            ok = 200 <= code < 400
            lat = (time.perf_counter() - t0) * 1000
            stats.record(ok, code, lat, url)
            mark = "OK" if ok else "FAIL"
            print(f"[{mark}] {code} {lat:.0f}ms {host} {url}", flush=True)
    except Exception as exc:
        lat = (time.perf_counter() - t0) * 1000
        stats.record(False, code, lat, url)
        print(f"[FAIL] 0 {lat:.0f}ms {host} {url} ({type(exc).__name__})", flush=True)


async def worker(
    worker_id: int,
    sites: list[str],
    proxy: str,
    interval: float,
    stats: Stats,
    timeout_s: float,
    session: aiohttp.ClientSession,
) -> None:
    rng = random.Random(worker_id * 7919 + int(time.time()) % 10000)
    await asyncio.sleep(rng.uniform(0, interval * 0.3))
    while not STOP:
        url = rng.choice(sites)
        await fetch_one(session, url, proxy, stats, timeout_s)
        await asyncio.sleep(interval)


async def reporter(stats: Stats, out_dir: Path, interval: int) -> None:
    log = out_dir / "stats.log"
    while not STOP:
        await asyncio.sleep(interval)
        snap = stats.snapshot()
        line = json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **snap})
        with log.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
        print(
            f"[stats] ok={snap['ok']} fail={snap['fail']} "
            f"p95={snap['p95_ms']}ms last={snap['last_code']} {snap['last_url']}",
            flush=True,
        )


async def run(args: argparse.Namespace) -> None:
    sites = load_sites(Path(args.sites_file))
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stats = Stats()

    connector = aiohttp.TCPConnector(limit=max(args.workers, 1) * 2, ttl_dns_cache=300)
    async with aiohttp.ClientSession(connector=connector, trust_env=True) as session:
        tasks = [
            asyncio.create_task(
                worker(i, sites, args.proxy, args.interval, stats, args.timeout, session)
            )
            for i in range(args.workers)
        ]
        tasks.append(asyncio.create_task(reporter(stats, out_dir, args.report_sec)))
        while not STOP:
            await asyncio.sleep(1)
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    summary = stats.snapshot()
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description="Random site browse test via SWG proxy")
    parser.add_argument("--sites-file", default=str(root / "config/random-browse-sites.txt"))
    parser.add_argument("--proxy", default=os.environ.get("PROXY_URL", "http://127.0.0.1:80"))
    parser.add_argument("--interval", type=float, default=float(os.environ.get("BROWSE_INTERVAL", "5")))
    parser.add_argument("--workers", type=int, default=int(os.environ.get("BROWSE_WORKERS", "1")))
    parser.add_argument("--timeout", type=float, default=25.0)
    parser.add_argument("--report-sec", type=int, default=60)
    parser.add_argument("--out-dir", default=os.environ.get("OUT_DIR", "benchmark-results/pilot-random-browse"))
    args = parser.parse_args()

    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)
    asyncio.run(run(args))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
