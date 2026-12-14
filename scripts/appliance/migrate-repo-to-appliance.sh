#!/usr/bin/env bash
# One-time: move full git repo + dev tooling to lab appliance.
# Safe to re-run (rsync incremental). Laptop can drop ~/Documents/GitHub/swg-project after.
#
#   ./scripts/appliance/migrate-repo-to-appliance.sh
#   ./scripts/appliance/migrate-repo-to-appliance.sh --with-benchmarks
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LAB="${LAB:-swg@192.168.122.78}"
REMOTE_DIR="${REMOTE_DIR:-/home/swg/swg-project}"
WITH_BENCHMARKS=0
[[ "${1:-}" == "--with-benchmarks" ]] && WITH_BENCHMARKS=1

RSYNC_EXCLUDES=(
  --exclude 'node_modules'
  --exclude 'sidecar/.venv'
  --exclude 'sidecar-cache'
  --exclude '__pycache__'
  --exclude '.venv-test'
  --exclude 'my-wasm-filter/target'
  --exclude '.cursor'
)
[[ "$WITH_BENCHMARKS" == "0" ]] && RSYNC_EXCLUDES+=(--exclude 'benchmark-results')

section() { printf '\n==> %s\n' "$1"; }

section "Rsync repo + .git to ${LAB}:${REMOTE_DIR}"
rsync -az --delete \
  "${RSYNC_EXCLUDES[@]}" \
  "${ROOT}/" "${LAB}:${REMOTE_DIR}/"

section "Remote dev bootstrap"
ssh "${LAB}" "SWG_HOME=${REMOTE_DIR} bash -s" <<'REMOTE'
set -euo pipefail
cd "$SWG_HOME"
find scripts -name '*.sh' -exec chmod +x {} + 2>/dev/null || true
bash scripts/appliance/setup-appliance-dev-env.sh
REMOTE

section "Redeploy HA stack + remove legacy stacks"
ssh "${LAB}" "cd ${REMOTE_DIR} && ./scripts/appliance/lab-teardown-legacy-stacks.sh && ./scripts/appliance/deploy-lab-appliance-ha.sh" 2>&1 | tail -25

section "Git remote on appliance"
ssh "${LAB}" "cd ${REMOTE_DIR} && git status -sb && git log -1 --oneline 2>/dev/null || echo 'no commits'"

cat <<EOF

migrate-repo-to-appliance: done

Appliance repo:  ssh ${LAB} 'cd ${REMOTE_DIR} && git status'
HA stack:        ssh ${LAB} 'cd ${REMOTE_DIR} && ./scripts/appliance/deploy-lab-appliance-ha.sh'
Load tests:      ssh ${LAB} 'cd ${REMOTE_DIR} && ./scripts/load-test/lab-load-test-timed.sh'
Admin UI:        ssh ${LAB} 'cd ${REMOTE_DIR}/admin-ui && npm run dev -- --host 0.0.0.0'

Single Phase 9 HA stack (:80 proxy, :8010 sidecar) — eval and test lane removed.

After verifying, free laptop space:
  rm -rf ${ROOT}

EOF
