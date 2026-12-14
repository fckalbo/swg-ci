#!/usr/bin/env python3
"""
Run 500+ URL requests for SWG / proxy testing.

Two modes:
  http      — GET each URL through an HTTP proxy (e.g. HAProxy at 127.0.0.1:80).
  classify  — POST JSON to sidecar /classify (same idea as tests/load_test.js, no k6 required).

Examples:
  # 600 GETs via local proxy (bypass heavy sites: use --urls-file with your own list)
  python3 scripts/load-test/url_throughput_test.py --mode http --proxy http://127.0.0.1:80 --count 600

  # 500 classify calls against sidecar (DEV_MODE may allow missing JWT)
  python3 scripts/load-test/url_throughput_test.py --mode classify --base-url http://127.0.0.1:8010 --count 500

  # Custom URL list (one URL per line)
  python3 scripts/load-test/url_throughput_test.py --mode http --proxy http://127.0.0.1:80 --urls-file ./my_urls.txt

  # JWT for strict auth
  export JWT="$(python3 scripts/identity/generate_jwt.py --sub loadtest --tenant_id global --roles auditor,superadmin)"
  python3 scripts/load-test/url_throughput_test.py --mode classify --jwt "$JWT" --count 500

  # 10k random mix + verdict histogram (lower --workers if remote sites reset connections)
  python3 scripts/load-test/url_throughput_test.py --mode classify --count 10000 --workers 12 --timeout 90 --seed 7
"""

from __future__ import annotations

import argparse
import json
import random
import ssl
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path

# Benign-majority blend (safe synthetic / public doc pages — same spirit as tests/load_test.js).
BENIGN = [
    "https://www.wikipedia.org/wiki/HTTPS",
    "https://www.example.com/",
    "https://www.cloudflare.com/learning/ssl/what-is-https/",
    "https://www.mozilla.org/",
    "https://github.com/",
    "https://www.iana.org/domains/reserved",
    "https://datatracker.ietf.org/doc/html/rfc2616",
]

EDGE_CASE = [
    "http://xn--tst-bma.example/login",
    "https://verify-account-updated.example-reset.net/signin",
    "http://tiny.example.test/phish-sim?q=free+gift+card",
]

BLOCK_STYLE = [
    "http://phishing.test.invalid/blocked-path",
    "http://malicious.example.invalid/payload",
    "http://dropper.test.invalid/signin",
]

_POOL = BENIGN + EDGE_CASE + BLOCK_STYLE


def build_url_list(
    count: int,
    *,
    seed: int | None,
    benign_pct: float = 82.0,
    edge_pct: float = 12.0,
    block_pct: float = 6.0,
) -> list[str]:
    """Weighted random URLs (benign / edge-case / `.invalid` block-style), like tests/load_test.js."""
    rng = random.Random(seed)
    out: list[str] = []
    b = max(0.0, benign_pct)
    e = max(0.0, edge_pct)
    bl = max(0.0, block_pct)
    total_w = b + e + bl
    if total_w <= 0:
        b, e, bl = 82.0, 12.0, 6.0
        total_w = b + e + bl
    b, e, bl = b / total_w, e / total_w, bl / total_w

    weights = (
        [(u, b / len(BENIGN)) for u in BENIGN]
        + [(u, e / len(EDGE_CASE)) for u in EDGE_CASE]
        + [(u, bl / len(BLOCK_STYLE)) for u in BLOCK_STYLE]
    )
    urls = [u for u, _ in weights]
    probs = [p for _, p in weights]

    def pick() -> str:
        r = rng.random()
        acc = 0.0
        for u, p in zip(urls, probs, strict=True):
            acc += p
            if r <= acc:
                return u
        return urls[0]

    for i in range(count):
        base = pick()
        sep = "&" if "?" in base else "?"
        out.append(f"{base}{sep}_seq={i}")
    return out


def load_urls_file(path: Path) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]


def percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * p
    f = int(k)
    c = min(f + 1, len(sorted_vals) - 1)
    if f == c:
        return sorted_vals[f]
    return sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)


def run_http_get(url: str, *, proxy: str | None, timeout: float) -> tuple[str, float, int | None, str | None, str | None]:
    t0 = time.perf_counter()
    try:
        handlers: list = []
        if proxy:
            handlers.append(
                urllib.request.ProxyHandler(
                    {
                        "http": proxy,
                        "https": proxy,
                    }
                )
            )
        opener = urllib.request.build_opener(*handlers)
        req = urllib.request.Request(url, method="GET")
        ctx = ssl.create_default_context()
        with opener.open(req, timeout=timeout, context=ctx) as resp:
            code = resp.getcode()
            # drain a small read so connection completes
            _ = resp.read(8192)
        elapsed_ms = (time.perf_counter() - t0) * 1000
        return url, elapsed_ms, code, None, None
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000
        return url, elapsed_ms, None, f"{type(exc).__name__}: {exc}", None


def _parse_verdict(body: bytes) -> str | None:
    try:
        j = json.loads(body.decode("utf-8"))
        v = j.get("verdict")
        return str(v) if v is not None else None
    except Exception:
        return None


def run_classify(
    url: str,
    *,
    base_url: str,
    jwt: str | None,
    timeout: float,
) -> tuple[str, float, int | None, str | None, str | None]:
    """Returns (url, elapsed_ms, http_code, error, verdict) — verdict only when JSON parse succeeds."""
    t0 = time.perf_counter()
    body = {
        "url": url,
        "method": "GET",
        "ja3_hash": "",
    }
    if jwt:
        body["jwt_token"] = jwt
    data = json.dumps(body).encode("utf-8")
    endpoint = f"{base_url.rstrip('/')}/classify"
    req = urllib.request.Request(
        endpoint,
        data=data,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            code = resp.getcode()
            raw = resp.read(65536)
        elapsed_ms = (time.perf_counter() - t0) * 1000
        verdict = _parse_verdict(raw) if 200 <= code < 300 else None
        return url, elapsed_ms, code, None, verdict
    except urllib.error.HTTPError as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000
        vb = exc.read() if exc.fp else b""
        verdict = _parse_verdict(vb) if 200 <= exc.code < 300 else None
        return url, elapsed_ms, exc.code, str(exc.reason), verdict
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000
        return url, elapsed_ms, None, f"{type(exc).__name__}: {exc}", None


def main() -> None:
    p = argparse.ArgumentParser(description="Run 500+ URL tests (HTTP via proxy or /classify).")
    p.add_argument("--mode", choices=("http", "classify"), default="classify", help="http=GET via proxy; classify=POST sidecar")
    p.add_argument("--count", type=int, default=500, help="Number of requests (default 500)")
    p.add_argument("--urls-file", type=Path, help="One URL per line (overrides synthetic list length)")
    p.add_argument("--seed", type=int, default=None, help="RNG seed for synthetic URL mix")
    p.add_argument("--workers", type=int, default=24, help="Concurrent workers (default 24)")
    p.add_argument("--timeout", type=float, default=45.0, help="Per-request timeout seconds")
    p.add_argument("--proxy", default="", help="HTTP proxy for --mode http, e.g. http://127.0.0.1:80")
    p.add_argument(
        "--base-url",
        default="http://127.0.0.1:8010",
        help="Sidecar base for --mode classify (HA sidecar-a host bind; single profile uses 8000)",
    )
    p.add_argument("--jwt", default="", help="Bearer token payload field jwt_token for /classify")
    p.add_argument("--sleep-ms", type=int, default=0, help="Optional sleep between submits (throttle)")
    p.add_argument(
        "--benign-pct",
        type=float,
        default=82.0,
        help="Synthetic mix: %% benign URLs (default 82; must sum with edge+block to 100)",
    )
    p.add_argument("--edge-pct", type=float, default=12.0, help="Synthetic mix: %% edge-case URLs (default 12)")
    p.add_argument(
        "--block-pct",
        type=float,
        default=6.0,
        help="Synthetic mix: %% .invalid block-style URLs (default 6) — expect classifier block",
    )
    args = p.parse_args()

    if args.urls_file:
        urls = load_urls_file(args.urls_file)
        if args.count and len(urls) < args.count:
            print(f"Note: only {len(urls)} URLs in file (expected at least {args.count}). Using all.", file=sys.stderr)
        elif len(urls) > args.count:
            urls = urls[: args.count]
    else:
        urls = build_url_list(
            args.count,
            seed=args.seed,
            benign_pct=args.benign_pct,
            edge_pct=args.edge_pct,
            block_pct=args.block_pct,
        )

    if args.mode == "http" and not args.proxy.strip():
        print("Error: --mode http requires --proxy (e.g. http://127.0.0.1:80)", file=sys.stderr)
        sys.exit(2)

    print(f"Mode={args.mode}  URLs={len(urls)}  workers={args.workers}  timeout={args.timeout}s", flush=True)

    results: list[tuple[str, float, int | None, str | None, str | None]] = []
    futures = set()
    t_start = time.perf_counter()

    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        for u in urls:
            if args.mode == "http":
                fut = ex.submit(run_http_get, u, proxy=args.proxy.strip() or None, timeout=args.timeout)
            else:
                fut = ex.submit(
                    run_classify,
                    u,
                    base_url=args.base_url,
                    jwt=args.jwt.strip() or None,
                    timeout=args.timeout,
                )
            futures.add(fut)
            if args.sleep_ms > 0:
                time.sleep(args.sleep_ms / 1000.0)

            while len(futures) >= args.workers * 2:
                done, futures = wait(futures, return_when=FIRST_COMPLETED)
                for d in done:
                    results.append(d.result())

        while futures:
            done, futures = wait(futures, return_when=FIRST_COMPLETED)
            for d in done:
                results.append(d.result())

    total_s = time.perf_counter() - t_start
    ok = sum(1 for _, _, c, e, _ in results if e is None and c is not None and 200 <= c < 300)
    failed = len(results) - ok
    codes: dict[int, int] = {}
    for _, _, c, e, _ in results:
        if e is None and c is not None:
            codes[c] = codes.get(c, 0) + 1
    latencies = sorted(ms for _, ms, c, e, _ in results if e is None and c is not None and 200 <= c < 300)

    print("\n--- Summary ---", flush=True)
    print(f"Total time:     {total_s:.2f}s  ({len(results) / total_s:.1f} req/s)" if total_s > 0 else "Total time: 0")
    print(f"OK (2xx):        {ok}")
    print(f"Failed / other:  {failed}")
    if codes:
        print("Status codes:   ", dict(sorted(codes.items())))
    if latencies:
        print(
            f"Latency ms (2xx):  p50={percentile(latencies, 0.5):.1f}  "
            f"p95={percentile(latencies, 0.95):.1f}  max={max(latencies):.1f}"
        )

    if args.mode == "classify":
        verdict_counts: dict[str, int] = {}
        blocked_like = 0
        for _, _, c, e, v in results:
            if e is not None or c is None or not (200 <= c < 300) or not v:
                continue
            verdict_counts[v] = verdict_counts.get(v, 0) + 1
            if v == "block" or v.startswith("block"):
                blocked_like += 1
        if verdict_counts:
            print("\n--- /classify verdicts (2xx with JSON verdict) ---", flush=True)
            for k in sorted(verdict_counts.keys(), key=lambda x: (-verdict_counts[x], x)):
                print(f"  {k!r}: {verdict_counts[k]}")
            print(f"  (aggregate 'block*'): {blocked_like}")
            exp_block = int(round(args.count * (args.block_pct / max(args.benign_pct + args.edge_pct + args.block_pct, 1e-9))))
            if not args.urls_file:
                print(
                    f"  Synthetic mix: ~{exp_block} URLs from block-style `.invalid` pool "
                    f"({args.block_pct:.1f}% of {args.count}). Verdict may be `block`, `rbi`, or `allow` "
                    f"depending on sidecar policy / models (not always `block`)."
                )

    errors = [(u, e) for u, _, c, e, _ in results if e is not None][:15]
    if errors:
        print("\nSample errors (up to 15):", flush=True)
        for u, e in errors:
            print(f"  {u[:80]}... | {e}" if len(u) > 80 else f"  {u} | {e}")

    if failed and ok == 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
