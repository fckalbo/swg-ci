#!/usr/bin/env bash
# Phase 5.1 negative test: injected drift must fail verify-qa-manifest-drift.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

GATE="$ROOT/scripts/appliance/verify-qa-manifest-drift.sh"
SHA_BAK="$ROOT/benchmark-results/.test-drift-sha.bak"
MARKER="$ROOT/benchmark-results/.test-drift-marker"

if [[ ! -x "$GATE" ]]; then
  chmod +x "$GATE"
fi

if [[ ! -f "$ROOT/benchmark-results/last-deploy.sha" ]]; then
  echo "WARN: seeding last-deploy.sha from current HEAD for negative test"
  git rev-parse HEAD >"$ROOT/benchmark-results/last-deploy.sha"
  "$ROOT/scripts/appliance/record-deploy-manifest.sh" >/dev/null
fi

cp "$ROOT/benchmark-results/last-deploy.sha" "$SHA_BAK"
echo "0000000000000000000000000000000000000000" >"$ROOT/benchmark-results/last-deploy.sha"

if "$GATE" >/dev/null 2>&1; then
  mv "$SHA_BAK" "$ROOT/benchmark-results/last-deploy.sha"
  echo "FAIL: drift gate did not reject bad deploy SHA" >&2
  exit 1
fi
echo "PASS: drift gate rejected bad deploy SHA"

touch "$MARKER"
if SWG_ALLOW_DIRTY_QA=0 git status --porcelain --untracked-files=no "$MARKER" >/dev/null 2>&1; then
  :
fi

# Inject tracked drift via git update-index assume-unchanged workaround: temp wrong sha already restored next
mv "$SHA_BAK" "$ROOT/benchmark-results/last-deploy.sha"

if ! SWG_ALLOW_DIRTY_QA=1 "$GATE" >/dev/null 2>&1; then
  echo "FAIL: drift gate failed after restore" >&2
  exit 1
fi
echo "PASS: drift gate accepts restored deploy SHA"
rm -f "$MARKER"
echo "==> QA drift negative test OK"
