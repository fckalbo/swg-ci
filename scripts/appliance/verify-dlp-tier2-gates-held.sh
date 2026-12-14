#!/usr/bin/env bash
# Assert Tier 2 buyer-gated flags remain held (0 / unset). No flips.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

echo "==> Tier 2 held-flag verify (buyer gates — see docs/audits/dlp-future-container-2026-10-27/54-tier2-buyer-gates.md)"

fail=0
check_container_flag() {
  local c="$1" var="$2" want="${3:-0}"
  local got
  got="$(docker exec "$c" printenv "$var" 2>/dev/null || true)"
  got="${got:-0}"
  if [[ "$got" != "$want" ]]; then
    echo "FAIL: $c $var=$got (want $want)"
    fail=1
  else
    echo "OK: $c $var=$got"
  fi
}

for c in swg-project-sidecar-a-1 swg-project-sidecar-b-1 swg-project-sidecar-c-1 swg-project-sidecar-d-1; do
  if ! docker ps --format '{{.Names}}' | grep -qx "$c"; then
    echo "SKIP: $c not running"
    continue
  fi
  check_container_flag "$c" DLP_BODY_PREVENT_EXT_PROC 0
  check_container_flag "$c" DLP_ENDPOINT_KERNEL_USB 0
  check_container_flag "$c" DLP_ENGINE_CLASSIFY 0
done

# Engine container if present
if docker ps --format '{{.Names}}' | grep -qx 'swg-project-dlp-engine-1'; then
  check_container_flag swg-project-dlp-engine-1 DLP_ENGINE_CLASSIFY 0
fi

if [[ "$fail" -ne 0 ]]; then
  echo "VERIFY_DLP_TIER2_GATES_HELD_FAIL"
  exit 1
fi
echo "VERIFY_DLP_TIER2_GATES_HELD_OK"
