#!/usr/bin/env python3
"""Fail when tracked config files contain JWTs or a concrete classify_jwt value."""

from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys

JWT_RE = re.compile(rb"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
CLASSIFY_VALUE_RE = re.compile(
    rb"""["']?classify_jwt["']?\s*[:=]\s*["']([^"']*)["']""",
    re.IGNORECASE,
)
POLICY_VALUE_RE = re.compile(
    rb"""["']?policy_bundle["']?\s*[:=]\s*["']([^"']*)["']""",
    re.IGNORECASE,
)


def find_violations(root: pathlib.Path) -> list[str]:
    result = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--", "config"],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    violations = []
    for encoded_path in result.stdout.split(b"\0"):
        if not encoded_path:
            continue
        relative = encoded_path.decode("utf-8", errors="surrogateescape")
        try:
            data = (root / relative).read_bytes()
        except OSError:
            continue
        jwt_match = JWT_RE.search(data)
        if b"\0" in data:
            classify_match = policy_match = None
        else:
            classify_match = CLASSIFY_VALUE_RE.search(data)
            policy_match = POLICY_VALUE_RE.search(data)
        if jwt_match or (
            classify_match
            and classify_match.group(1).strip()
            and not classify_match.group(1).startswith(b"__")
        ) or (
            policy_match
            and policy_match.group(1).strip()
            and not policy_match.group(1).startswith(b"__")
        ):
            violations.append(relative)
    return violations


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[2])
    args = parser.parse_args()
    violations = find_violations(args.root.resolve())
    if violations:
        for path in violations:
            print(f"ERROR: secret-like value in tracked config file: {path}", file=sys.stderr)
        return 1
    print("OK: no JWT or concrete Wasm credential/policy value in tracked config files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
