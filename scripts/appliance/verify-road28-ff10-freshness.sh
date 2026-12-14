#!/usr/bin/env bash
# ForceCommand-safe: R28-B ff_10 threat-fetcher freshness polish.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_INTEL_ENABLED THREAT_FEED_ENABLED

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
# Negation-safe: only fail on absolute overclaims (not "Not 'AI catches all'").
BANNED='AI catches all new threats\.|ML protection shipped|fake freshness shipped|Fully secure'

echo "==> UI freshness markers"
grep -q 'data-testid="intel-freshness"' admin-ui/src/features/security/IntelPage.jsx
grep -F "Not 'AI catches all'" admin-ui/src/features/security/IntelPage.jsx

echo "==> intel status freshness"
python3 ./scripts/ops/swg-admin.py show intel feeds --freshness 2>/dev/null \
  | tee /tmp/r28-intel.json \
  || python3 ./scripts/ops/swg-admin.py show intel status --freshness | tee /tmp/r28-intel.json

python3 - <<'PY'
import json
d=json.load(open("/tmp/r28-intel.json"))
fr=d.get("freshness") or {}
feeds=fr.get("feeds") or []
assert isinstance(feeds, list) and len(feeds) >= 1, feeds
for f in feeds:
    assert "last_sync_age" in f or f.get("status") in ("ok","stale","empty","not_configured"), f
    assert "badge" in f or "status" in f
    assert "slo_seconds" in f or "slo_seconds" in fr
claims=d.get("claims") or {}
assert claims.get("ai_catches_all") is False
assert claims.get("ml_protection") is False
air=fr.get("airgap_mirror") or {}
assert "available" in air or "path" in air
hon=(fr.get("honesty") or d.get("honesty") or "").lower()
assert "ai catches all" not in hon or "not" in hon
print("OK: freshness feeds + claims")
PY
if grep -Eqi "${BANNED}" /tmp/r28-intel.json; then
  # Allow honesty lines that explicitly negate
  if grep -Eqi "Not 'AI catches all|not .*AI catches all|Not ML protection" /tmp/r28-intel.json; then
    echo "OK: banned phrases only in honesty negation"
  else
    echo "FAIL banned"; exit 1
  fi
fi

echo "PASS verify-road28-ff10-freshness"
