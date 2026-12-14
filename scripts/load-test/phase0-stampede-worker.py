#!/usr/bin/env python3
"""Concurrent classify stampede against sidecar-b/c/d (run inside sidecar container)."""
from __future__ import annotations

import concurrent.futures
import json
import os
import sys
import time
import urllib.error
import urllib.request

TARGETS = ["http://sidecar-b:8000", "http://sidecar-c:8000", "http://sidecar-d:8000"]


def post_classify(base: str, url: str, jwt: str) -> bool:
    body = json.dumps({"url": url, "method": "GET", "jwt_token": jwt}).encode()
    req = urllib.request.Request(
        f"{base}/classify",
        data=body,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=45) as resp:
            resp.read()
        return True
    except Exception:
        return False


def worker(worker_id: int, stop_at: float, url: str, jwt: str) -> tuple[int, int]:
    base = TARGETS[worker_id % len(TARGETS)]
    ok = fail = 0
    while time.monotonic() < stop_at:
        if post_classify(base, url, jwt):
            ok += 1
        else:
            fail += 1
    return ok, fail


def main() -> None:
    url = os.environ["STAMPEDE_URL"]
    jwt = os.environ["JWT"]
    duration = int(os.environ.get("DURATION", "25"))
    workers = int(os.environ.get("WORKERS", "100"))
    stop_at = time.monotonic() + duration
    t0 = time.monotonic()
    total_ok = total_fail = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(worker, i, stop_at, url, jwt) for i in range(workers)]
        for fut in concurrent.futures.as_completed(futs):
            ok, fail = fut.result()
            total_ok += ok
            total_fail += fail
    elapsed = time.monotonic() - t0
    print(
        json.dumps(
            {
                "targets": TARGETS,
                "url": url,
                "workers": workers,
                "duration_s": duration,
                "elapsed_s": round(elapsed, 2),
                "ok": total_ok,
                "fail": total_fail,
                "rps": round(total_ok / elapsed, 2) if elapsed else 0,
            }
        ),
        flush=True,
    )
    if total_ok == 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
