#!/usr/bin/env bash
# Gate A2 — dry-run stale background leader lock recovery (lab only).
#
#   ./scripts/appliance/pilot-leader-lock-dryrun.sh
#   ./scripts/appliance/pilot-leader-lock-dryrun.sh --skip-dlp-test
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

SKIP_DLP="${1:-}"
TARGET="${PILOT_LEADER_DRYRUN_SIDECAR:-swg-project-sidecar-b-1}"
LEADER_KEY="swg:sidecar:background_leader"

redis_cli() {
  local rp auth=()
  rp="$(docker exec swg-project-redis-master-1 printenv REDIS_PASSWORD 2>/dev/null || true)"
  [[ -n "$rp" ]] && auth=(-a "$rp")
  docker exec swg-project-redis-master-1 redis-cli "${auth[@]}" "$@" 2>/dev/null
}

echo "==> Leader lock dry-run ($(date -Iseconds))"
before="$(redis_cli GET "$LEADER_KEY" || true)"
echo "    lock before: ${before:-<empty>}"

echo "==> stop $TARGET (simulate sidecar death)"
docker stop "$TARGET" >/dev/null
sleep 3
mid="$(redis_cli GET "$LEADER_KEY" || true)"
echo "    lock while down: ${mid:-<empty>} (may still reference dead holder)"

stuck=0
for c in a b c d; do
  cn="swg-project-sidecar-${c}-1"
  docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "$cn" || continue
  if docker logs "$cn" 2>&1 | tail -15 | grep -q "another worker holds the lock"; then
    stuck=$((stuck + 1))
  fi
done
echo "    sidecars reporting stale lock: $stuck"

echo "==> recovery: DEL $LEADER_KEY + restart $TARGET"
redis_cli DEL "$LEADER_KEY" >/dev/null
docker start "$TARGET" >/dev/null
sleep 8

after="$(redis_cli GET "$LEADER_KEY" || true)"
echo "    lock after recovery: ${after:-<empty>}"

if [[ -z "$after" ]]; then
  echo "WARN: leader not re-elected within 8s — check sidecar logs" >&2
else
  echo "PASS: leader re-elected ($after)"
fi

if [[ "$SKIP_DLP" == "--skip-dlp-test" ]]; then
  echo "==> skipped DLP idempotent verify (--skip-dlp-test)"
  exit 0
fi

echo "==> DLP tap idempotent smoke (post-recovery)"
if "${ROOT}/scripts/appliance/verify-dlp-tap-idempotent-failover.sh" 2>&1 | tail -3; then
  echo "PASS: leader lock dry-run complete"
else
  echo "FAIL: DLP verify after leader recovery" >&2
  exit 1
fi
