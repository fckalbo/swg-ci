#!/usr/bin/env bash
# ForceCommand-safe: hot-patch 107 Strong closeout modules into live sidecars.
# - CASB canary prefers non-AI hosts (compile.py)
# - ZTNA prefix / preferred_username / public issuer (config_render.py)
# - DLP coverage_ledger on queue/status (mime_honesty + dlp_events)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

FILES=(
  sidecar/app/access/compile.py
  sidecar/app/ztna/config_render.py
  sidecar/app/dlp/mime_honesty.py
  sidecar/app/routes/dlp_events.py
)

for f in "${FILES[@]}"; do
  [[ -f "$f" ]] || { echo "FAIL missing $f"; exit 1; }
done

mapfile -t SIDECARS < <(docker ps --format '{{.Names}}' | grep -E 'swg-project-sidecar-[abcd]-1' | sort || true)
[[ ${#SIDECARS[@]} -gt 0 ]] || { echo "FAIL no sidecars"; exit 1; }

echo "==> docker cp 107 Strong modules"
for c in "${SIDECARS[@]}"; do
  docker cp sidecar/app/access/compile.py "$c:/app/app/access/compile.py"
  docker cp sidecar/app/ztna/config_render.py "$c:/app/app/ztna/config_render.py"
  docker cp sidecar/app/dlp/mime_honesty.py "$c:/app/app/dlp/mime_honesty.py"
  docker cp sidecar/app/routes/dlp_events.py "$c:/app/app/routes/dlp_events.py"
  echo "  patched $c"
done

echo "==> restart sidecars"
docker restart "${SIDECARS[@]}"
echo "==> wait ready"
for i in $(seq 1 30); do
  if curl -sf -m 3 http://127.0.0.1:8010/ready >/dev/null 2>&1; then
    echo "sidecar ready (try $i)"
    exit 0
  fi
  sleep 2
done
echo "WARN: /ready not up yet; continue"
exit 0
