#!/usr/bin/env bash
# ForceCommand-safe: R27-B DNS operator mode (ff_18) onto live sidecars.
# Does not claim guaranteed DNS filtering. Does not couple /ready to Blocky.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)
FILES=(
  app/dns/store.py
  app/dns/admin_routes.py
  app/dns/routes.py
)

echo "==> docker cp R27-B dns modules into sidecars"
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  if ! docker ps --format '{{.Names}}' | grep -qx "$c"; then
    echo "skip missing $c"
    continue
  fi
  for rel in "${FILES[@]}"; do
    src="${ROOT}/sidecar/${rel}"
    [[ -f "$src" ]] || { echo "MISSING $src" >&2; exit 1; }
    docker cp "$src" "${c}:/app/${rel}"
  done
  echo "copied -> $c"
done

echo "==> restart sidecars"
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  docker ps --format '{{.Names}}' | grep -qx "$c" && docker restart "$c" >/dev/null || true
done

for i in $(seq 1 60); do
  curl -sf -o /dev/null "http://127.0.0.1:8010/ready" && { echo "sidecar ready (${i})"; break; }
  sleep 1
done
curl -sf -o /dev/null "http://127.0.0.1:8010/ready" || { echo "FAIL: sidecar not ready"; exit 1; }
echo "PASS apply-road27-ff18-dns-enable"
