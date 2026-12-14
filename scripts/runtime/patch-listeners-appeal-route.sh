#!/usr/bin/env bash
# Insert Envoy HTTPS listener route for POST /appeal → sidecar_cluster (matches listeners.yaml.j2).
set -euo pipefail

FILE="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/config/dynamic/listeners.yaml}"

if grep -q 'prefix: "/appeal"' "$FILE" 2>/dev/null; then
  echo "Already contains /appeal route: $FILE"
  exit 0
fi

python3 <<PY
from pathlib import Path
p = Path("$FILE")
text = p.read_text()
needle = """            routes:
            - match:
                connect_matcher: {}"""
insert = """            routes:
            - match:
                prefix: "/appeal"
              route:
                cluster: sidecar_cluster
                timeout: 30s
            - match:
                connect_matcher: {}"""
if needle not in text:
    raise SystemExit("Could not find route block to patch in " + str(p))
p.write_text(text.replace(needle, insert, 1))
print("Patched", p)
PY
