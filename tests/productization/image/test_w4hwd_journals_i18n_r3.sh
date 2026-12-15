#!/usr/bin/env bash
# W4-HW-d r3 P2/P3: Health journals-on-root honesty in all 8 Admin UI locales.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ME=test_w4hwd_journals_i18n_r3
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
pass() { printf '%s: OK: %s\n' "$ME" "$*"; }

locales=(en-US fr-FR de-DE es-ES ja-JP zh-Hans ar-SA pt-BR)
for loc in "${locales[@]}"; do
  f="$REPO_ROOT/admin-ui/src/i18n/locales/$loc/system.json"
  [[ -f $f ]] || die "missing locale $f"
  grep -q 'dataDiskJournalsNote\|journalsOnRoot\|data_disk_journals' "$f" || \
    die "$loc system.json must include a journals-on-root honesty key for data disk missing"
done
pass "8 locales have journals-on-root honesty key"

# HealthPage must surface the note
HP="$REPO_ROOT/admin-ui/src/features/system/health/HealthPage.jsx"
grep -qE 'dataDiskJournalsNote|journalsOnRoot|journals' "$HP" || \
  die "HealthPage must show journals-on-root honesty when data disk missing"
pass "HealthPage references journals honesty"

echo "$ME: OK"
