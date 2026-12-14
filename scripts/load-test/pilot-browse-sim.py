#!/usr/bin/env python3
"""Continuous multi-user browsing simulation through SWG HTTP proxy."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import signal
import ssl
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
    hosts: set[str] = field(default_factory=set)
    errors: dict[str, int] = field(default_factory=dict)

    def record(
        self,
        ok: bool,
        code: int,
        lat: float,
        url: str,
        *,
        exc: str | None = None,
    ) -> None:
        if ok:
            self.ok += 1
            self.lat_ms.append(lat)
        else:
            self.fail += 1
        self.codes[str(code)] = self.codes.get(str(code), 0) + 1
        if exc:
            self.errors[exc] = self.errors.get(exc, 0) + 1
        try:
            self.hosts.add(urlparse(url).hostname or "?")
        except Exception:
            pass

    def snapshot(self) -> dict[str, Any]:
        l = sorted(self.lat_ms[-500:])
        p95 = l[int(len(l) * 0.95)] if len(l) >= 20 else (l[-1] if l else None)
        total = self.ok + self.fail
        return {
            "ok": self.ok,
            "fail": self.fail,
            "total": total,
            "success_pct": round(100 * self.ok / total, 1) if total else 0,
            "p95_ms": round(p95, 1) if p95 is not None else None,
            "unique_hosts": len(self.hosts),
            "top_codes": dict(sorted(self.codes.items(), key=lambda x: -x[1])[:6]),
            "top_errors": dict(sorted(self.errors.items(), key=lambda x: -x[1])[:6]),
        }


def load_urls(path: Path) -> list[str]:
    urls = [
        ln.strip()
        for ln in path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if not urls:
        raise SystemExit(f"no URLs in {path}")
    return urls


def split_personas(urls: list[str], users: int) -> list[list[str]]:
    buckets: list[list[str]] = [[] for _ in range(users)]
    for i, u in enumerate(urls):
        buckets[i % users].append(u)
    return buckets


async def user_loop(
    proxy: str,
    user_id: int,
    pool: list[str],
    stats: Stats,
    think_min: float,
    think_max: float,
    timeout_s: float,
    *,
    insecure: bool = False,
    max_retries: int = 3,
) -> None:
    rng = random.Random(user_id * 9973 + int(time.time()) % 100000)
    idx = 0
    ssl_ctx = ssl.create_default_context()
    if insecure:
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
    connector = aiohttp.TCPConnector(
        limit=30,
        limit_per_host=20,
        ttl_dns_cache=300,
        enable_cleanup_closed=True,
        keepalive_timeout=45,
        ssl=ssl_ctx if insecure else True,
    )
    async with aiohttp.ClientSession(connector=connector, trust_env=True) as session:
        while not STOP:
            if not pool:
                await asyncio.sleep(5)
                continue
            url = pool[idx % len(pool)]
            idx += 1
            if rng.random() < 0.15:
                url = rng.choice(pool)
            t0 = time.perf_counter()
            code = 0
            last_exc: Exception | None = None
            for attempt in range(max_retries):
                try:
                    async with session.get(
                        url,
                        proxy=proxy,
                        timeout=aiohttp.ClientTimeout(total=timeout_s, connect=min(10.0, timeout_s)),
                        allow_redirects=True,
                        ssl=ssl_ctx if insecure else None,
                    ) as resp:
                        await resp.read()
                        code = resp.status
                    host = urlparse(url).hostname or ""
                    ok = 200 <= code < 400 or (code == 403 and "block-" in host)
                    stats.record(ok, code, (time.perf_counter() - t0) * 1000, url)
                    last_exc = None
                    break
                except aiohttp.ClientHttpProxyError as exc:
                    host = urlparse(url).hostname or ""
                    if exc.status == 403 and "block-" in host:
                        stats.record(True, 403, (time.perf_counter() - t0) * 1000, url)
                        last_exc = None
                        break
                    last_exc = exc
                    if attempt + 1 < max_retries:
                        await asyncio.sleep(0.05 * (2**attempt))
                        continue
                except (aiohttp.ClientError, asyncio.TimeoutError, ConnectionError, OSError) as exc:
                    last_exc = exc
                    if attempt + 1 < max_retries:
                        await asyncio.sleep(0.05 * (2**attempt))
                        continue
                except Exception as exc:
                    last_exc = exc
                    break
            if last_exc is not None:
                exc_key = f"{type(last_exc).__name__}:{last_exc!r}"
                stats.record(False, code or 0, (time.perf_counter() - t0) * 1000, url, exc=exc_key)
            await asyncio.sleep(rng.uniform(think_min, think_max))


async def reporter(stats: Stats, out_dir: Path, interval: int) -> None:
    log = out_dir / "stats.log"
    while not STOP:
        await asyncio.sleep(interval)
        snap = stats.snapshot()
        line = json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **snap})
        with log.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
        print(
            f"[browse-sim] ok={snap['ok']} fail={snap['fail']} "
            f"p95={snap['p95_ms']}ms hosts={snap['unique_hosts']} codes={snap['top_codes']}",
            flush=True,
        )


async def run(args: argparse.Namespace) -> None:
    urls = load_urls(Path(args.urls_file))
    personas = split_personas(urls, args.users)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stats = Stats()

    tasks = [
        asyncio.create_task(
            user_loop(
                args.proxy,
                i,
                personas[i],
                stats,
                args.think_min,
                args.think_max,
                args.timeout,
                insecure=args.insecure,
                max_retries=args.max_retries,
            )
        )
        for i in range(args.users)
    ]
    tasks.append(asyncio.create_task(reporter(stats, out_dir, args.report_sec)))
    if args.duration > 0:
        await asyncio.sleep(args.duration)
        global STOP
        STOP = True
    else:
        while not STOP:
            await asyncio.sleep(1)
    for t in tasks:
        t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)

    summary = stats.snapshot()
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


def main() -> int:
    parser = argparse.ArgumentParser(description="Pilot browse simulation via SWG proxy")
    parser.add_argument("--urls-file", required=True)
    parser.add_argument("--proxy", default=os.environ.get("PROXY_URL", "http://192.168.122.79:80"))
    parser.add_argument("--users", type=int, default=int(os.environ.get("PILOT_SIM_USERS", "3")))
    parser.add_argument("--think-min", type=float, default=float(os.environ.get("THINK_MIN", "3")))
    parser.add_argument("--think-max", type=float, default=float(os.environ.get("THINK_MAX", "12")))
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--duration", type=int, default=int(os.environ.get("DURATION", "0")),
                        help="Seconds; 0 = run until SIGTERM")
    parser.add_argument("--report-sec", type=int, default=60)
    parser.add_argument("--out-dir", default=os.environ.get("OUT_DIR", "benchmark-results/pilot-browse-sim"))
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Skip TLS verification (lab self-signed certs via CONNECT proxy)",
    )
    parser.add_argument("--max-retries", type=int, default=int(os.environ.get("BROWSE_MAX_RETRIES", "3")))
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)
    asyncio.run(run(args))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
