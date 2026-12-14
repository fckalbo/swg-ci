#!/usr/bin/env python3
"""Load scripts/data/verification_*_domains.txt into Redis (tenant global)."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
BLOCKLIST_FILE = REPO_ROOT / "scripts" / "data" / "verification_blocklist_domains.txt"
WHITELIST_FILE = REPO_ROOT / "scripts" / "data" / "verification_whitelist_domains.txt"
CHUNK = 100


def _docker_compose_prefix(compose_file: Path) -> list[str]:
    cmd = ["docker", "compose"]
    proj = os.environ.get("COMPOSE_PROJECT_NAME", "").strip()
    if proj:
        cmd += ["-p", proj]
    cmd += ["-f", str(compose_file), "--profile", "ha"]
    return cmd


def _parse_domains(path: Path) -> list[str]:
    out: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.split("#", 1)[0].strip().lower()
        if not s:
            continue
        out.append(s)
    return out


def _redis_sadd_many(compose_file: Path, key: str, members: list[str]) -> None:
    for i in range(0, len(members), CHUNK):
        chunk = members[i : i + CHUNK]
        cmd = _docker_compose_prefix(compose_file) + [
            "exec",
            "-T",
            "redis",
            "redis-cli",
            "SADD",
            key,
            *chunk,
        ]
        r = subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))
        if r.returncode != 0:
            raise SystemExit(f"redis SADD failed for {key}: {r.stderr or r.stdout}")


def main() -> None:
    p = argparse.ArgumentParser(description="SADD verification block/whitelist domains to Redis.")
    p.add_argument("--compose-file", type=Path, default=REPO_ROOT / "docker-compose.yml")
    p.add_argument("--tenant", default="global")
    p.add_argument("--blocklist-only", action="store_true")
    p.add_argument("--whitelist-only", action="store_true")
    args = p.parse_args()

    bl_key = f"tenant:{args.tenant}:swg:blocklist"
    wl_key = f"tenant:{args.tenant}:swg:whitelist"

    do_bl = not args.whitelist_only
    do_wl = not args.blocklist_only

    if do_bl:
        d = _parse_domains(BLOCKLIST_FILE)
        print(f"SADD {len(d)} domains → {bl_key}", flush=True)
        _redis_sadd_many(args.compose_file, bl_key, d)
    if do_wl:
        d = _parse_domains(WHITELIST_FILE)
        print(f"SADD {len(d)} domains → {wl_key}", flush=True)
        _redis_sadd_many(args.compose_file, wl_key, d)
        # Fan-out to sidecars so in-memory whitelist replicas reload (channel matches WHITELIST_PUBSUB_CHANNEL).
        msg = json.dumps({"v": 1, "op": "reload", "tenant_id": args.tenant}, separators=(",", ":"))
        pub_cmd = _docker_compose_prefix(args.compose_file) + [
            "exec",
            "-T",
            "redis",
            "redis-cli",
            "PUBLISH",
            "swg:whitelist:events",
            msg,
        ]
        pr = subprocess.run(pub_cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))
        if pr.returncode != 0:
            raise SystemExit(f"redis PUBLISH whitelist reload failed: {pr.stderr or pr.stdout}")

    print("Done.", flush=True)


if __name__ == "__main__":
    main()
