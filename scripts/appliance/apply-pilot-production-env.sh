#!/usr/bin/env bash
# Merge config/pilot.production.env.example into .env (idempotent key updates).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

SRC="${ROOT}/config/pilot.production.env.example"
ENV_FILE="${ROOT}/.env"

[[ -f "$SRC" ]] || { echo "Missing $SRC" >&2; exit 1; }
[[ -f "$ENV_FILE" ]] || cp .env.example "$ENV_FILE"

python3 - "$SRC" "$ENV_FILE" <<'PY'
import sys
from pathlib import Path

src = Path(sys.argv[1])
env = Path(sys.argv[2])
overlay = {}
for line in src.read_text(encoding="utf-8").splitlines():
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    if "=" not in line:
        continue
    k, v = line.split("=", 1)
    overlay[k.strip()] = v.strip()

lines = env.read_text(encoding="utf-8").splitlines()
out, seen = [], set()
for line in lines:
    if line.strip().startswith("#") or "=" not in line:
        out.append(line)
        continue
    k = line.split("=", 1)[0].strip()
    if k in overlay:
        out.append(f"{k}={overlay[k]}")
        seen.add(k)
    else:
        out.append(line)

for k, v in overlay.items():
    if k not in seen:
        out.append(f"{k}={v}")

env.write_text("\n".join(out).rstrip() + "\n", encoding="utf-8")
print(f"OK: merged {len(overlay)} production keys into {env}")
PY
