#!/usr/bin/env bash
# Fixture test for resolve_modules.py (doc 24 §B).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
python3 scripts/appliance/resolve_modules.py --layout ha --format json | python3 -c '
import json,sys
p=json.load(sys.stdin)
assert p["enabled"]["ai-edge"] is True
assert p["enabled"]["ai-heavy"] is True
assert "mod-ai-edge" in p["compose_profiles"]
assert "mod-ai-heavy" in p["compose_profiles"]
assert p["enabled"]["dns"] is False
assert "dns" not in p["compose_profiles"]
'
python3 scripts/appliance/resolve_modules.py --layout lite --pack community --format json | python3 -c '
import json,sys
p=json.load(sys.stdin)
assert p["pack"]=="community"
assert p["enabled"]["rbi"] and p["enabled"]["ai-edge"]
assert not p["enabled"]["ai-heavy"]
assert "mail" in p["compose_profiles"]
'
python3 scripts/appliance/resolve_modules.py --layout lite --pack lite --format json | python3 -c '
import json,sys
p=json.load(sys.stdin)
assert p["enabled"]["rbi"] and not p["enabled"]["ai-edge"]
assert "mod-rbi" in p["compose_profiles"]
assert "mail" not in p["compose_profiles"]
'
python3 scripts/appliance/resolve_modules.py --layout lite --modules core --format json | python3 -c '
import json,sys
p=json.load(sys.stdin)
assert p["enabled"].get("ai-edge") is False
assert "mod-ai-edge" not in p["compose_profiles"]
'
python3 scripts/appliance/resolve_modules.py --layout ha --modules core,dlp --format json | python3 -c '
import json,sys
p=json.load(sys.stdin)
assert p["enabled"]["dlp"]
assert "mod-dlp" in p["compose_profiles"]
assert "minio" not in p["prune_services"]
'
python3 scripts/appliance/resolve_modules.py --layout ha --format json | python3 -c '
import json,sys
p=json.load(sys.stdin)
assert p["prune_services"] == [], p["prune_services"]
assert p["operator_named_modules"] is False
'
python3 scripts/appliance/resolve_modules.py --layout lite --modules none --format json | python3 -c '
import json,sys
p=json.load(sys.stdin)
assert p["enabled"].get("rbi") is False
assert "mod-rbi" not in p["compose_profiles"]
'
python3 scripts/appliance/resolve_modules.py --layout ha --modules core --format json | python3 -c '
import json,sys
p=json.load(sys.stdin)
assert p["enabled"].get("rbi") is False
for svc in ("goblin-control","goblin-runner","goblin-proxy"):
    assert svc in p["prune_services"], p["prune_services"]
'
if python3 scripts/appliance/resolve_modules.py --layout ha --modules core,badmod 2>/dev/null; then
  echo "FAIL: expected exit 2 for unknown module" >&2
  exit 1
fi
echo "OK: resolve_modules fixtures"
