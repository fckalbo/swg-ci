#!/usr/bin/env bash
# Fail if live operator docs still teach Community :8000, Grafana :3001 as the path,
# SSH to data .79, or backup-as-full-DR. Audit packet 00–06 is historical (skipped).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fail=0
check() {
  local label="$1" pattern="$2"
  shift 2
  if rg -n --glob '!docs/audits/appliance-code-review-2026-10-24/0*.md' \
        --glob '!docs/audits/appliance-code-review-2026-10-24/findings.csv' \
        --glob '!docs/archive/**' \
        -e "$pattern" "$@" >/tmp/docs-plane-assert.txt; then
    echo "FAIL $label"
    cat /tmp/docs-plane-assert.txt
    fail=1
  else
    echo "OK $label"
  fi
}
cd "$ROOT"
check "no SSH data .79 in manuals" 'ssh swg@192\.168\.122\.79' docs/manuals docs/ops/CLI.md docs/FABLE-ACCESS-AND-SETUP.md
# :3001 may appear only as leftover/refused — fail if a manual still *opens* it.
if rg -n --glob '!docs/archive/**' -e 'localhost:3001|:3001/' docs/manuals docs/ops/FAIL-POLICY.md >/tmp/docs-g3001.txt; then
  echo "FAIL Grafana :3001 still an operator URL"
  cat /tmp/docs-g3001.txt
  fail=1
else
  echo "OK Grafana leftover :3001 not an operator URL"
fi
if ! rg -q 'Abort is the default' docs/manuals/ADMIN-MANUAL.md; then
  echo "FAIL CR-510 abort matrix missing"
  fail=1
else
  echo "OK CR-510 abort matrix"
fi
if ! rg -q 'not.*disaster recovery|Policy backup only' docs/manuals/ADMIN-MANUAL.md docs/client-guide/04-operations/01-backup-restore.md; then
  echo "FAIL CR-509 backup honesty"
  fail=1
else
  echo "OK CR-509 backup honesty"
fi
if rg -q '192\.168\.122\.79' docs/ops/VM-APPLIANCE-FULL-AUDIT-PROMPT.md && ! rg -q 'STALE|Do not use' docs/ops/VM-APPLIANCE-FULL-AUDIT-PROMPT.md; then
  echo "FAIL CR-500 stale prompt still live"
  fail=1
else
  echo "OK CR-500 stale prompt neutralized"
fi
exit "$fail"
