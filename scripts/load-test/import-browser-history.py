#!/usr/bin/env python3
"""Import HTTP(S) URLs from Chrome/Chromium/Edge/Firefox history into pilot browse list."""
from __future__ import annotations

import argparse
import os
import re
import shutil
import sqlite3
import tempfile
from pathlib import Path
from urllib.parse import urlparse

CHROME_PATHS = [
    "~/.config/google-chrome/Default/History",
    "~/.config/chromium/Default/History",
    "~/.config/BraveSoftware/Brave-Browser/Default/History",
    "~/.config/microsoft-edge/Default/History",
]

SKIP_PATTERNS = re.compile(
    r"(chrome://|chrome-extension://|file://|localhost|127\.0\.0\.1|192\.168\.|10\.\d+\.|"
    r"mail\.google\.com|accounts\.google\.com|login\.|signin\.|auth\.|oauth)",
    re.I,
)


def find_history_db() -> Path | None:
    for raw in CHROME_PATHS:
        p = Path(os.path.expanduser(raw))
        if p.is_file():
            return p
    ff = Path(os.path.expanduser("~/.mozilla/firefox"))
    if ff.is_dir():
        for prof in ff.iterdir():
            places = prof / "places.sqlite"
            if places.is_file():
                return places
    return None


def read_chrome_urls(db: Path, limit: int) -> list[tuple[str, int]]:
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".db")
    tmp.close()
    shutil.copy2(db, tmp.name)
    try:
        con = sqlite3.connect(tmp.name)
        rows = con.execute(
            "SELECT url, visit_count FROM urls WHERE url LIKE 'http%' ORDER BY visit_count DESC LIMIT ?",
            (limit * 3,),
        ).fetchall()
        con.close()
        return [(u, int(c)) for u, c in rows]
    finally:
        os.unlink(tmp.name)


def read_firefox_urls(db: Path, limit: int) -> list[tuple[str, int]]:
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".db")
    tmp.close()
    shutil.copy2(db, tmp.name)
    try:
        con = sqlite3.connect(tmp.name)
        rows = con.execute(
            """
            SELECT p.url, COUNT(h.id) AS visits
            FROM moz_places p
            JOIN moz_historyvisits h ON h.place_id = p.id
            WHERE p.url LIKE 'http%'
            GROUP BY p.url
            ORDER BY visits DESC
            LIMIT ?
            """,
            (limit * 3,),
        ).fetchall()
        con.close()
        return [(u, int(c)) for u, c in rows]
    finally:
        os.unlink(tmp.name)


def normalize(url: str) -> str | None:
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        return None
    if SKIP_PATTERNS.search(url):
        return None
    p = urlparse(url)
    if not p.netloc:
        return None
    # Prefer http for proxy lab (CONNECT handles https); keep scheme as-is
    return url.split("#")[0]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--history", type=Path, help="Path to History/places.sqlite")
    ap.add_argument("--out", type=Path, required=True, help="Output URL list")
    ap.add_argument("--limit", type=int, default=200)
    ap.add_argument("--merge", action="store_true", help="Append to existing out file")
    args = ap.parse_args()

    db = args.history or find_history_db()
    if not db or not db.is_file():
        raise SystemExit("No browser history database found — pass --history PATH")

    is_ff = db.name == "places.sqlite"
    rows = read_firefox_urls(db, args.limit) if is_ff else read_chrome_urls(db, args.limit)

    seen: set[str] = set()
    urls: list[str] = []
    for url, _visits in rows:
        n = normalize(url)
        if n and n not in seen:
            seen.add(n)
            urls.append(n)
        if len(urls) >= args.limit:
            break

    if not urls:
        raise SystemExit("No suitable HTTP URLs extracted")

    header = f"# Imported from {db} ({len(urls)} URLs)\n"
    mode = "a" if args.merge else "w"
    existing = set()
    if args.merge and args.out.is_file():
        for line in args.out.read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                existing.add(line)

    with args.out.open(mode, encoding="utf-8") as f:
        if not args.merge:
            f.write(header)
        for u in urls:
            if u not in existing:
                f.write(u + "\n")

    print(f"Wrote {len(urls)} URLs to {args.out}")


if __name__ == "__main__":
    main()
