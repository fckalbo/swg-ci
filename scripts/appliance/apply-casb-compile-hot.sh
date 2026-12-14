#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"; cd "$ROOT"
for c in $(docker ps --format '{{.Names}}' | grep -E 'sidecar-[abcd]-1' ); do
  docker cp sidecar/app/access/compile.py "$c:/app/app/access/compile.py" && echo "cp $c"
done
echo "apply-casb-compile-hot: OK"
