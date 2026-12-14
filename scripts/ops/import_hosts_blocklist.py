#!/usr/bin/env python3
"""
Download a hosts-format blocklist (e.g. StevenBlack unified hosts) and SADD hostnames
into Redis tenant:{tenant}:swg:blocklist.

Default source: StevenBlack/hosts (aggregated malware + ad/malware hosts — review scope
and licenses: https://github.com/StevenBlack/hosts ).

Usage:
  python3 scripts/ops/import_hosts_blocklist.py
  python3 scripts/ops/import_hosts_blocklist.py --max-domains 50000
  python3 scripts/ops/import_hosts_blocklist.py --replace-blocklist   # DEL key first (destructive)

Requires: docker compose redis service (same pattern as other scripts in scripts/).
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path
from urllib.request import Request, urlopen

REPO_ROOT = Path(__file__).resolve().parents[1]

DEFAULT_HOSTS_URL = (
    "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
)
# StevenBlack uses 0.0.0.0; some lists use 127.0.0.1 for the same purpose.
BLOCK_IPS = frozenset(
    {
        "0.0.0.0",
        "127.0.0.1",
    }
)
SKIP_HOSTS = frozenset({"localhost", "local", "broadcasthost", "ip6-localhost", "ip6-loopback"})
CHUNK = 2500


def _docker_compose_prefix(compose_file: Path) -> list[str]:
    cmd = ["docker", "compose"]
    proj = os.environ.get("COMPOSE_PROJECT_NAME", "").strip()
    if proj:
        cmd += ["-p", proj]
    cmd += ["-f", str(compose_file), "--profile", "ha"]
    return cmd


def _looks_like_ipv4_host(h: str) -> bool:
    parts = h.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def _is_valid_blocklist_hostname(h: str) -> bool:
    if ":" in h:
        return False
    if _looks_like_ipv4_host(h):
        return False
    if "." not in h:
        return False
    return True


def _parse_hosts_line(line: str) -> list[str]:
    line = line.split("#", 1)[0].strip()
    if not line:
        return []
    parts = line.split()
    if len(parts) < 2:
        return []
    ip = parts[0].lower()
    if ip not in BLOCK_IPS:
        return []
    out: list[str] = []
    for raw in parts[1:]:
        h = raw.strip().lower().rstrip(".")
        if not h or h in SKIP_HOSTS or "*" in h or not _is_valid_blocklist_hostname(h):
            continue
        out.append(h)
    return out


def _redis_del_key(compose_file: Path, key: str) -> None:
    cmd = _docker_compose_prefix(compose_file) + [
        "exec",
        "-T",
        "redis",
        "redis-cli",
        "DEL",
        key,
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))
    if r.returncode != 0:
        raise SystemExit(f"redis DEL failed: {r.stderr or r.stdout}")


def _redis_sadd_chunk(compose_file: Path, key: str, members: list[str]) -> None:
    cmd = _docker_compose_prefix(compose_file) + [
        "exec",
        "-T",
        "redis",
        "redis-cli",
        "SADD",
        key,
        *members,
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))
    if r.returncode != 0:
        raise SystemExit(f"redis SADD failed: {r.stderr or r.stdout}")


def main() -> None:
    p = argparse.ArgumentParser(description="Import hosts-format blocklist into Redis swg:blocklist.")
    p.add_argument("--url", default=DEFAULT_HOSTS_URL, help="Raw hosts file URL")
    p.add_argument("--compose-file", type=Path, default=REPO_ROOT / "docker-compose.yml")
    p.add_argument("--tenant", default="global")
    p.add_argument("--max-domains", type=int, default=0, help="0 = no limit")
    p.add_argument(
        "--replace-blocklist",
        action="store_true",
        help="DELETE the blocklist key before import (removes existing policy blocklist for tenant)",
    )
    args = p.parse_args()

    key = f"tenant:{args.tenant}:swg:blocklist"
    req = Request(args.url, headers={"User-Agent": "swg-import-hosts-blocklist/1.0"})

    if args.replace_blocklist:
        print(f"DEL {key} …", flush=True)
        _redis_del_key(args.compose_file, key)

    print(f"GET {args.url!r} (streaming) …", flush=True)
    seen: set[str] = set()
    batch: list[str] = []
    total = 0
    lines = 0
    max_d = args.max_domains

    def flush() -> bool:
        """Flush batch to Redis. Returns True if import should stop (max_d reached)."""
        nonlocal batch, total
        while batch:
            if max_d and total >= max_d:
                batch.clear()
                return True
            limit = CHUNK
            if max_d:
                limit = min(CHUNK, max_d - total)
            chunk = batch[:limit]
            batch = batch[len(chunk) :]
            if not chunk:
                return bool(max_d and total >= max_d)
            _redis_sadd_chunk(args.compose_file, key, chunk)
            total += len(chunk)
            print(f"  SADD … {total} unique domains", flush=True)
            if max_d and total >= max_d:
                return True
        return False

    with urlopen(req, timeout=300) as resp:
        while True:
            raw = resp.readline()
            if not raw:
                break
            lines += 1
            for d in _parse_hosts_line(raw.decode("utf-8", errors="replace")):
                if d in seen:
                    continue
                seen.add(d)
                batch.append(d)
                if len(batch) >= CHUNK and flush():
                    print(f"Stopped at --max-domains={max_d}", flush=True)
                    print(f"Done. Lines read: {lines}, unique domains added (this run): {total}", flush=True)
                    print(f"Redis key: {key}", flush=True)
                    return
        if flush() and max_d:
            print(f"Stopped at --max-domains={max_d}", flush=True)

    print(f"Done. Lines read: {lines}, unique domains added (this run): {total}", flush=True)
    print(f"Redis key: {key}", flush=True)


if __name__ == "__main__":
    main()
