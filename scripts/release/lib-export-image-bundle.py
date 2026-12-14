#!/usr/bin/env python3
"""Deduped image bundle names and manifest rows for export-images.sh."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from collections import defaultdict


def bundle_stem(image: str) -> str:
    """Filesystem-safe stem for an image ref (no .tar.zst)."""
    digest_short = None
    ref = image
    if "@sha256:" in image:
        ref, _, digest = image.partition("@sha256:")
        digest_short = digest[:12].lower()

    ref = re.sub(r"^docker\.io/library/", "", ref)
    ref = re.sub(r"^docker\.io/", "", ref)
    safe = ref.replace("/", "_").replace(":", "_")
    if digest_short:
        safe = f"{safe}_{digest_short}"
    if len(safe) > 180:
        safe = f"{safe[:120]}_{hashlib.sha256(image.encode()).hexdigest()[:12]}"
    return safe


def image_digest_field(image: str) -> str | None:
    m = re.search(r"@sha256:([a-f0-9]+)", image)
    if m:
        return f"sha256:{m.group(1)}"
    if image.startswith("amastan/"):
        return f"tag:{image.split(':', 1)[-1]}"
    if re.match(r"goblin-(control|runner):", image):
        return f"tag:{image.split(':', 1)[-1]}"
    return None


def aggregate_pairs(
    pairs: list[tuple[str, str]],
    compose_services: set[str] | None = None,
) -> list[dict]:
    by_img: dict[str, list[str]] = defaultdict(list)
    for svc, img in pairs:
        if not img:
            continue
        by_img[img].append(svc)

    compose_services = compose_services or set()
    rows: list[dict] = []
    for img in sorted(by_img):
        svcs = sorted(set(by_img[img]))
        if svcs and all(s not in compose_services for s in svcs):
            source = "goblin-catalog"
        else:
            source = "compose"
        rows.append(
            {
                "image": img,
                "bundle": f"{bundle_stem(img)}.tar.zst",
                "digest": image_digest_field(img),
                "size_bytes": None,
                "services": svcs,
                "source": source,
            }
        )
    return rows


def read_pairs_stream(f) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for ln in f:
        ln = ln.strip()
        if not ln or "\t" not in ln:
            continue
        svc, img = ln.split("\t", 1)
        out.append((svc, img))
    return out


def cmd_aggregate() -> int:
    compose_env = (os.environ.get("COMPOSE_SERVICES") or "").strip()
    compose_services = {s for s in compose_env.split(",") if s}
    pairs = read_pairs_stream(sys.stdin)
    rows = aggregate_pairs(pairs, compose_services)
    json.dump(rows, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


def cmd_stem() -> int:
    if len(sys.argv) < 3:
        print("usage: lib-export-image-bundle.py stem IMAGE_REF", file=sys.stderr)
        return 2
    print(bundle_stem(sys.argv[2]))
    return 0


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: aggregate | stem IMAGE", file=sys.stderr)
        return 2
    if sys.argv[1] == "aggregate":
        return cmd_aggregate()
    if sys.argv[1] == "stem":
        return cmd_stem()
    print(f"unknown command: {sys.argv[1]}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())