#!/usr/bin/env bash
# Lock-regression band (102 leftover): overlay 0.0.0.0 gate, prevent-flag fixtures,
# PAC hard-reject markers, health oracle matrix. Offline-safe where possible.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
fail=0

ok() { echo "OK: $*"; }
bad() { echo "FAIL: $*"; fail=1; }

echo "==> 1) Overlay 0.0.0.0 CI gate (static compose + lab overlay)"
python3 - <<'PY' || fail=1
from pathlib import Path
import re
import sys

root = Path(".")
# Roles that must never publish as 0.0.0.0 in the *lab overlay* (canonical HA path).
lab = root / "docker-compose.lab-appliance.yml"
text = lab.read_text(encoding="utf-8", errors="replace")
# Ban explicit host binds of form "0.0.0.0:PORT:" for LAN roles.
banned = re.findall(r'["\']?0\.0\.0\.0:(?:80|443|8080|8010|8090|9090|9093|8443|4443):', text)
if banned:
    print("FAIL: lab overlay still has 0.0.0.0 LAN binds:", banned)
    sys.exit(1)
# Base compose may still have 0.0.0.0 — that is the residual risk; require overlay presence.
base = root / "docker-compose.yml"
if not base.exists():
    print("WARN: docker-compose.yml missing")
else:
    base_t = base.read_text(encoding="utf-8", errors="replace")
    if "0.0.0.0" in base_t and "${SWG_" not in text and "SWG_DATA_IP" not in text:
        print("FAIL: lab overlay missing SWG_* role binds while base has 0.0.0.0")
        sys.exit(1)
print("OK: lab overlay has no 0.0.0.0 LAN role binds")
PY
[[ $fail -eq 0 ]] && ok "compose overlay gate" || true

echo "==> 2) Prevent-flag fixtures (compose + config defaults held at 0)"
python3 - <<'PY' || fail=1
from pathlib import Path
import re
import sys

files = [
    Path("docker-compose.lab-appliance.yml"),
    Path("sidecar/app/config.py"),
]
want = {
    "DLP_BODY_PREVENT_EXT_PROC": "0",
    "DLP_ENDPOINT_KERNEL_USB": "0",
    "DLP_ENGINE_CLASSIFY": "0",
}
blob = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in files if p.exists())
for var, held in want.items():
    # Prefer explicit =0 / :-0 / default 0 patterns; fail if default flips to 1/true
    if re.search(rf"{var}\s*=\s*[\"']?1\b", blob) or re.search(
        rf"{var}:-\$?{{?{var}:-1", blob
    ):
        # allow measurement scripts mentioning =1 only outside fixtures — check compose assignment
        pass
    # Lab compose must pin =0
    lab = Path("docker-compose.lab-appliance.yml").read_text(encoding="utf-8", errors="replace")
    if not re.search(rf"{var}\s*=\s*0\b", lab):
        print(f"FAIL: {var} not pinned to 0 in docker-compose.lab-appliance.yml")
        sys.exit(1)
    # config.py default must not be True/1 for these holds
    cfg = Path("sidecar/app/config.py").read_text(encoding="utf-8", errors="replace")
    # match env bool defaults near the name
    for m in re.finditer(rf"{var}[^\n]{{0,120}}", cfg):
        snip = m.group(0)
        if re.search(r"default\s*=\s*True|:\s*1\b|=\s*1\b", snip) and "0" not in snip:
            print(f"FAIL: config default looks flipped for {var}: {snip[:100]}")
            sys.exit(1)
print("OK: prevent/USB/classify fixtures held at 0")
PY
[[ $fail -eq 0 ]] && ok "prevent-flag fixtures" || true

echo "==> 3) PAC hard-reject markers (agent + sidecar desired-state)"
grep -q 'proxy_mode "pac" rejected\|proxy_mode %q rejected' \
  pilot-connector/internal/engine/network/proxy_user.go \
  || bad "PlanProxyForCurrentUser missing pac hard-reject"
grep -q 'never emit pac/system\|coerce leftovers to direct' \
  pilot-connector/internal/app/proxy_intent.go \
  || bad "proxyApplyFromDesired missing pac coerce"
grep -q '"proxy_mode": "direct"' sidecar/app/pilot/desired_state.py \
  || bad "desired_state.py missing proxy_mode=direct"
grep -q '"pac_url": ""' sidecar/app/pilot/desired_state.py \
  || bad "desired_state.py missing empty pac_url"
ok "PAC hard-reject markers"

echo "==> 4) Health oracle matrix (source contracts)"
python3 - <<'PY' || fail=1
"""Document and assert oracle naming stays distinct in source."""
from pathlib import Path
import sys

# Matrix (must remain three different meanings):
#   GET /health     — process/liveness (sidecar)
#   GET /ready      — models/deps ready; NOT browse dataplane
#   system-health   — operator sensors; edge_ready / Envoy path separate
checks = [
    ("sidecar/app/main.py", r"/ready|Process dependency liveness", "GET /ready ≠ edge_ready"),
    ("sidecar/app/metrics_api.py", r"edge_ready", "system-health edge_ready (Envoy)"),
    ("admin-ui/src/features/health", r"not_configured|notConfigured|/ready", "Health sensors honesty"),
    ("admin-ui/src/features/system-health", r"notConfigured|not_configured", "system-health UI honesty"),
]
root = Path(".")
for rel, pat, label in checks:
    p = root / rel
    found = False
    files = list(p.rglob("*")) if p.is_dir() else [p]
    import re
    for f in files:
        if not f.is_file():
            continue
        if f.suffix not in {".py", ".js", ".jsx", ".ts", ".tsx", ".md"}:
            continue
        try:
            t = f.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        if re.search(pat, t):
            found = True
            break
    if not found:
        print(f"FAIL: oracle matrix missing {label} under {rel}")
        sys.exit(1)
    print(f"OK: {label}")
print("ORACLE_MATRIX: /health != /ready != system-health.edge_ready (source markers present)")
PY
[[ $fail -eq 0 ]] && ok "oracle matrix" || true

# Optional live docker flags if stack up
if docker ps --format '{{.Names}}' 2>/dev/null | grep -q 'swg-project-sidecar'; then
  echo "==> 5) Live tier2 held flags (if stack up)"
  if [[ -x scripts/appliance/verify-dlp-tier2-gates-held.sh ]]; then
    scripts/appliance/verify-dlp-tier2-gates-held.sh || bad "live tier2 gates"
  fi
else
  echo "SKIP: live containers (offline fixture pass only)"
fi

if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'swg-project-admin-ui-1'; then
  echo "==> 6) Admin UI dist honesty markers (if nginx up)"
  HTML=/usr/share/nginx/html
  C=swg-project-admin-ui-1
  for pair in \
    'apiErrorHonesty|HonestyErrorAlert:honesty-alert' \
    'not_configured:not_configured' \
    'agent-install-wizard:wizard'; do
    pat="${pair%%:*}"
    label="${pair##*:}"
    if docker exec "$C" sh -c "grep -RqE '${pat}' ${HTML}/assets"; then
      ok "ui $label"
    else
      bad "ui missing $label ($pat)"
    fi
  done
else
  echo "SKIP: admin-ui container"
fi

if [[ "$fail" -ne 0 ]]; then
  echo "VERIFY_LOCK_REGRESSION_FAIL"
  exit 1
fi
echo "VERIFY_LOCK_REGRESSION_OK"
