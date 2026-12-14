#!/usr/bin/env python3
"""Long-running pilot browse simulation — few virtual users through SWG proxy."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import signal
import statistics
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import List
from urllib.parse import urljoin, urlparse

try:
    import aiohttp
except ImportError:
    print("ERROR: pip install aiohttp", file=sys.stderr)
    sys.exit(1)

# Sub-paths fetched after landing page (same host) — simulates page assets
ASSET_PATHS = (
    "/favicon.ico",
    "/robots.txt",
    "/sitemap.xml",
    "/static/main.css",
    "/assets/logo.png",
    "/api/health",
    "/.well-known/security.txt",
)

USER_PROFILES = (
    {"name": "alice", "think": (4, 12), "burst": 0.35, "news_bias": 0.6},
    {"name": "bob", "think": (2, 8), "burst": 0.55, "news_bias": 0.2},
    {"name": "carol", "think": (6, 18), "burst": 0.25, "news_bias": 0.4},
)


@dataclass
class GlobalStats:
    ok: int = 0
    fail: int = 0
    latencies_ms: List[float] = field(default_factory=list)
    errors: dict = field(default_factory=dict)
    by_user: dict = field(default_factory=dict)

    def record(self, user: str, ok: bool, latency_ms: float, err: str = ""):
        if ok:
            self.ok += 1
            self.latencies_ms.append(latency_ms)
            u = self.by_user.setdefault(user, {"ok": 0, "fail": 0})
            u["ok"] += 1
        else:
            self.fail += 1
            key = err or "unknown"
            self.errors[key] = self.errors.get(key, 0) + 1
            u = self.by_user.setdefault(user, {"ok": 0, "fail": 0})
            u["fail"] += 1

    def snapshot(self, elapsed_s: float) -> dict:
        l = sorted(self.latencies_ms[-5000:])
        pct = lambda p: l[int(len(l) * p / 100)] if l else None
        total = self.ok + self.fail
        return {
            "ts": datetime.now(timezone.utc).isoformat(),
            "elapsed_s": round(elapsed_s, 1),
            "requests": total,
            "ok": self.ok,
            "fail": self.fail,
            "success_pct": round(100 * self.ok / total, 2) if total else 0,
            "rps": round(self.ok / elapsed_s, 3) if elapsed_s > 0 else 0,
            "latency_ms": {
                "p50": round(pct(50), 1) if l else None,
                "p95": round(pct(95), 1) if l else None,
                "max": round(max(l), 1) if l else None,
            },
            "errors": dict(sorted(self.errors.items(), key=lambda x: -x[1])[:10]),
            "by_user": self.by_user,
        }


def load_urls(path: Path) -> list[str]:
    urls: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line.startswith(("http://", "https://")):
            urls.append(line)
    if not urls:
        raise SystemExit(f"No URLs in {path}")
    return urls


def partition_urls(urls: list[str], n_users: int) -> list[list[str]]:
    """Give each user a slice + shared pool for variety."""
    buckets: list[list[str]] = [[] for _ in range(n_users)]
    news_kw = ("news", "bbc", "reuters", "cnn", "guardian", "nytimes", "techcrunch", "verge", "wired")
    dev_kw = ("github", "python", "docker", "kubernetes", "stackoverflow", "mozilla", "kernel", "nginx")
    for i, url in enumerate(urls):
        low = url.lower()
        if any(k in low for k in dev_kw):
            buckets[1 % n_users].append(url)
        elif any(k in low for k in news_kw):
            buckets[0 % n_users].append(url)
        else:
            buckets[i % n_users].append(url)
    for b in buckets:
        random.shuffle(b)
    return buckets


async def fetch_one(
    session: aiohttp.ClientSession,
    url: str,
    proxy: str,
    stats: GlobalStats,
    user: str,
    timeout_s: float,
) -> None:
    t0 = time.perf_counter()
    try:
        async with session.get(
            url,
            proxy=proxy,
            allow_redirects=True,
            timeout=aiohttp.ClientTimeout(total=timeout_s),
        ) as resp:
            await resp.read()
            ok = 200 <= resp.status < 400
            lat = (time.perf_counter() - t0) * 1000
            stats.record(user, ok, lat, f"http_{resp.status}" if not ok else "")
    except Exception as e:
        lat = (time.perf_counter() - t0) * 1000
        stats.record(user, False, lat, type(e).__name__)


def asset_urls(base_url: str, n: int) -> list[str]:
    parsed = urlparse(base_url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    paths = random.sample(ASSET_PATHS, k=min(n, len(ASSET_PATHS)))
    return [urljoin(root, p) for p in paths]


async def virtual_user(
    user_id: int,
    profile: dict,
    url_pool: list[str],
    proxy: str,
    stats: GlobalStats,
    stop_at: float,
    timeout_s: float,
    session: aiohttp.ClientSession,
):
    name = profile["name"]
    think_lo, think_hi = profile["think"]
    burst_p = profile["burst"]
    pool = url_pool if url_pool else []

    await asyncio.sleep(random.uniform(0, 5))

    while time.monotonic() < stop_at:
        if not pool:
            await asyncio.sleep(5)
            continue

        base = random.choice(pool)
        await fetch_one(session, base, proxy, stats, name, timeout_s)

        # Simulate page load: 1–4 extra requests on same host
        if random.random() < burst_p:
            for extra in asset_urls(base, random.randint(1, 4)):
                if time.monotonic() >= stop_at:
                    break
                await fetch_one(session, extra, proxy, stats, name, timeout_s)
                await asyncio.sleep(random.uniform(0.05, 0.3))

        await asyncio.sleep(random.uniform(think_lo, think_hi))


async def stats_reporter(
    stats: GlobalStats,
    out_dir: Path,
    interval: float,
    stop_at: float,
    started: float,
):
    log_path = out_dir / "samples.jsonl"
    while time.monotonic() < stop_at:
        await asyncio.sleep(interval)
        snap = stats.snapshot(time.monotonic() - started)
        with log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(snap, separators=(",", ":")) + "\n")
        lat = snap["latency_ms"]
        print(
            f"[{snap['ts']}] users active ok={snap['ok']} fail={snap['fail']} "
            f"rps={snap['rps']:.2f} p95={lat.get('p95')}ms errors={len(snap['errors'])}",
            flush=True,
        )


async def run_sim(args: argparse.Namespace) -> int:
    urls = load_urls(Path(args.url_file))
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    profiles = USER_PROFILES[: args.users]
    buckets = partition_urls(urls, len(profiles))

    meta = {
        "started": datetime.now(timezone.utc).isoformat(),
        "proxy": args.proxy,
        "users": [p["name"] for p in profiles],
        "url_count": len(urls),
        "run_hours": args.run_hours,
        "think_s": [p["think"] for p in profiles],
    }
    (out_dir / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    stats = GlobalStats()
    started = time.monotonic()
    stop_at = started + args.run_hours * 3600 if args.run_hours > 0 else float("inf")

    stop = asyncio.Event()

    def _handle_sig(*_):
        stop.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            asyncio.get_running_loop().add_signal_handler(sig, _handle_sig)
        except NotImplementedError:
            pass

    connector = aiohttp.TCPConnector(limit=args.users * 8, limit_per_host=4)
    async with aiohttp.ClientSession(connector=connector) as session:
        tasks = [
            asyncio.create_task(
                virtual_user(i, profiles[i], buckets[i], args.proxy, stats, stop_at, args.timeout, session)
            )
            for i in range(len(profiles))
        ]
        tasks.append(asyncio.create_task(stats_reporter(stats, out_dir, args.stats_interval, stop_at, started)))

        while not stop.is_set() and time.monotonic() < stop_at:
            await asyncio.sleep(1)

        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    final = stats.snapshot(time.monotonic() - started)
    (out_dir / "summary.json").write_text(json.dumps(final, indent=2), encoding="utf-8")
    print(json.dumps(final, indent=2))
    return 0 if final["fail"] == 0 or final["ok"] > 0 else 1


def main() -> None:
    root = Path(__file__).resolve().parents[2]
    ap = argparse.ArgumentParser(description="Pilot multi-user browse simulation via SWG proxy")
    ap.add_argument("--proxy", default=os.environ.get("PROXY_URL", "http://127.0.0.1:80"))
    ap.add_argument("--url-file", default=str(root / "config/pilot-browse-urls.txt"))
    ap.add_argument("--users", type=int, default=int(os.environ.get("PILOT_SIM_USERS", "3")))
    ap.add_argument("--run-hours", type=float, default=float(os.environ.get("PILOT_SIM_HOURS", "0")),
                    help="0 = run until SIGINT/SIGTERM")
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--stats-interval", type=float, default=60.0)
    ap.add_argument("--out-dir", default=os.environ.get(
        "PILOT_SIM_OUT",
        str(root / "benchmark-results/pilot-browse-sim"),
    ))
    args = ap.parse_args()

    if args.run_hours <= 0:
        args.run_hours = 8760.0  # ~1 year cap; stop via signal

    sys.exit(asyncio.run(run_sim(args)))


if __name__ == "__main__":
    main()
