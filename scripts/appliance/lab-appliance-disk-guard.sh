#!/usr/bin/env bash
# Free Docker build cache when appliance root disk is nearly full (lab VM).
set -euo pipefail
THRESHOLD="${DISK_GUARD_THRESHOLD:-92}"
USE=$(df / | tail -1 | awk '{print $5}' | tr -d '%')
echo "root disk use: ${USE}%"
if [[ "$USE" -lt "$THRESHOLD" ]]; then
  echo "OK: below ${THRESHOLD}% threshold"
  exit 0
fi
echo "WARN: disk >= ${THRESHOLD}% — pruning unused Docker data"
docker image prune -af 2>/dev/null || true
docker builder prune -af 2>/dev/null || true
docker container prune -f 2>/dev/null || true
# Host venvs are not used by Docker sidecar — safe on lab appliance only.
for bloat in sidecar/venv sidecar/htmlcov venv .venv venv~ htmlcov model-cache sidecar-cache; do
  if [[ -d "${HOME}/swg-project/${bloat}" ]]; then
    echo "  removing ~/swg-project/${bloat}"
    rm -rf "${HOME}/swg-project/${bloat}" 2>/dev/null || true
  fi
done
USE_AFTER=$(df / | tail -1 | awk '{print $5}' | tr -d '%')
echo "disk after prune: ${USE_AFTER}%"
if [[ "$USE_AFTER" -ge 98 ]]; then
  echo "FAIL: disk still critical (${USE_AFTER}%)" >&2
  exit 1
fi
