#!/usr/bin/env python3
"""Export http(s) URLs from Brave/Chromium History SQLite (read-only copy if locked)."""
from __future__ import annotations

import argparse
import glob
import os
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

SKIP_PREFIXES = (
    "chrome://",
    "brave://",
    "file://",
    "devtools://",
    "chrome-extension://",
    "about:",
)
SKIP_HOSTS = {
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
}


def discover_history() -> Path | None:
    env = os.environ.get("BRAVE_HISTORY", "").strip()
    if env:
        p = Path(env).expanduser()
        return p if p.is_file() else None
    candidates: list[str] = []
    home = Path.home()
    candidates.extend(
        glob.glob(str(home / "snap/brave/*/.config/BraveSoftware/Brave-Browser/*/History"))
    )
    candidates.extend(
        glob.glob(str(home / ".config/BraveSoftware/Brave-Browser/*/History"))
    )
    candidates.extend(
        glob.glob(str(home / ".config/Chromium/Default/History"))
    )
    candidates.extend(
        glob.glob(str(home / ".config/google-chrome/Default/History"))
    )
    if not candidates:
        return None
    return Path(max(candidates, key=lambda p: Path(p).stat().st_mtime))


def open_history(path: Path) -> sqlite3.Connection:
    """Open History DB; copy to temp first so reads work while Brave is running."""
    tmp = Path(tempfile.gettempdir()) / f"brave-history-{os.getpid()}.db"
    shutil.copy2(path, tmp)
    return sqlite3.connect(str(tmp))


def ok_url(url: str) -> bool:
    url = (url or "").strip()
    if not url.startswith(("http://", "https://")):
        return False
    if any(url.startswith(p) for p in SKIP_PREFIXES):
        return False
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        return False
    if not host or host in SKIP_HOSTS:
        return False
    if host.endswith(".local"):
        return False
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract Brave browser history URLs")
    parser.add_argument("--history", help="Path to History SQLite file")
    parser.add_argument("-o", "--output", required=True, help="Output text file (one URL per line)")
    parser.add_argument("--limit", type=int, default=1500, help="Max URLs (most recent first)")
    parser.add_argument("--min-visits", type=int, default=1)
    args = parser.parse_args()

    hist = Path(args.history).expanduser() if args.history else discover_history()
    if not hist or not hist.is_file():
        print("FAIL: Brave History not found — set BRAVE_HISTORY=/path/to/History", file=sys.stderr)
        return 1

    conn = open_history(hist)
    rows = conn.execute(
        """
        SELECT url, visit_count, last_visit_time
        FROM urls
        WHERE visit_count >= ?
        ORDER BY last_visit_time DESC
        LIMIT ?
        """,
        (args.min_visits, max(args.limit * 3, args.limit)),
    ).fetchall()
    conn.close()

    seen: set[str] = set()
    out: list[str] = []
    for url, _vc, _t in rows:
        if not ok_url(url):
            continue
        key = url.split("#", 1)[0]
        if key in seen:
            continue
        seen.add(key)
        out.append(url)
        if len(out) >= args.limit:
            break

    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text("\n".join(out) + ("\n" if out else ""), encoding="utf-8")
    print(f"OK: exported {len(out)} URLs from {hist} -> {args.output}")
    return 0 if out else 1


if __name__ == "__main__":
    raise SystemExit(main())
