#!/usr/bin/env python3
"""Resume-friendly multi-range ISO download (Microsoft CDN advertises Accept-Ranges)."""
from __future__ import annotations

import os
import sys
import threading
import urllib.request
from pathlib import Path

UA = "Mozilla/5.0 (compatible; amastan-lab-fetch/1.0)"


def content_length(url: str) -> int:
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=30) as r:
        return int(r.headers["Content-Length"])


def fetch_range(url: str, dest: Path, start: int, end: int, idx: int) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Range": f"bytes={start}-{end}"})
    with urllib.request.urlopen(req, timeout=120) as r, dest.open("r+b") as f:
        f.seek(start)
        while True:
            chunk = r.read(1024 * 256)
            if not chunk:
                break
            f.write(chunk)


def download(url: str, dest: Path, parts: int = 8) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    total = content_length(url)
    print(f"==> {dest.name} {total} bytes ({parts} parts)", flush=True)
    if dest.exists() and dest.stat().st_size == total:
        print(f"OK: {dest.name} already complete")
        return
    tmp = dest.with_suffix(dest.suffix + ".part")
    if not tmp.exists() or tmp.stat().st_size != total:
        with tmp.open("wb") as f:
            f.truncate(total)
    span = (total + parts - 1) // parts
    threads: list[threading.Thread] = []
    for i in range(parts):
        start = i * span
        end = min(total - 1, (i + 1) * span - 1)
        t = threading.Thread(target=fetch_range, args=(url, tmp, start, end, i), daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join()
    if tmp.stat().st_size != total:
        raise SystemExit(f"FAIL size {tmp.stat().st_size} != {total}")
    tmp.replace(dest)
    print(f"OK: {dest.name}", flush=True)


def main() -> None:
    if len(sys.argv) != 3:
        print("usage: fetch-iso-parallel.py URL DEST", file=sys.stderr)
        raise SystemExit(2)
    download(sys.argv[1], Path(sys.argv[2]), parts=int(os.environ.get("ISO_PARTS", "8")))


if __name__ == "__main__":
    main()
