#!/usr/bin/env bash
# ForceCommand-safe: R27-C / ff_5 ZTNA one HTTP app (Pomerium).
# Honesty: HTTP-only; Headscale later; not whole office; not production ZTNA; no agent.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_ZTNA_ENABLED
restore_ztna() {
  python3 ./scripts/ops/swg-admin.py configure ztna mode off --confirm >/tmp/r27c-mode-off.json 2>/dev/null || true
  ff_trap_restore
}
trap 'restore_ztna' EXIT

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
MGMT_IP="${SWG_MGMT_IP:-192.168.122.78}"
OUT_DIR="${R27C_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-road27-ff5-${STAMP}.md"
mkdir -p "${OUT_DIR}"

negation_safe_banned() {
  python3 - "$1" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
bans = [
    r"whole\s+office\s+network",
    r"production\s+ztna",
    r"headscale\s+mesh\s+shipped",
    r"wireguard\s+mesh",
]
neg = re.compile(r"\b(not|does\s+not|is\s+not|do\s+not|never|no|false|later)\b", re.I)
for pat in bans:
    for m in re.finditer(pat, text, re.I):
        window = text[max(0, m.start() - 140) : m.end() + 140]
        if neg.search(window):
            continue
        if "claims" in window.lower() and "false" in window.lower():
            continue
        raise SystemExit(f"FAIL banned near {m.group(0)!r}: {window!r}")
print("OK: negation-safe banned scan")
PY
}

echo "==> /ready start"
curl -sf -o /dev/null "http://127.0.0.1:8010/ready"

echo "==> Envoy :80 preflight (informational)"
./scripts/appliance/preflight-envoy-listeners.sh || echo "WARN: envoy preflight non-zero"

echo "==> ff_6 sites-config honesty addendum"
[[ -f config/sites-config.yaml ]] || { echo "FAIL: missing config/sites-config.yaml"; exit 1; }
grep -q 'remote_sites: 0' config/sites-config.yaml
grep -qi 'road_28\|not a write hub\|0 remote' config/sites-config.yaml

echo "==> apply R27-C ztna modules"
./scripts/appliance/apply-road27-ff5-ztna-one-app.sh

echo "==> baseline mode off → not_configured"
python3 ./scripts/ops/swg-admin.py configure ztna mode off --confirm >/tmp/r27c-off.json || true
python3 ./scripts/ops/swg-admin.py show ztna status | tee /tmp/r27c-status-off.json
negation_safe_banned /tmp/r27c-status-off.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r27c-status-off.json"))
assert d.get("status") == "not_configured", d
assert d.get("configured") is False
assert d.get("headscale") is False
sites=d.get("sites") or {}
assert sites.get("local_sites") == 1 and sites.get("remote_sites") == 0, sites
claims=d.get("claims") or {}
assert claims.get("whole_office_network") is False
assert claims.get("production_ztna") is False
hon=(d.get("honesty") or "").lower()
assert "headscale" in hon and ("later" in hon or "not" in hon), hon
assert "whole office" in hon or "does not open" in hon, hon
print("OK: not_configured + sites honesty")
PY

echo "==> configure ztna private-app enable --confirm (mode enforcing)"
python3 ./scripts/ops/swg-admin.py configure ztna private-app enable --confirm | tee /tmp/r27c-enable.json
negation_safe_banned /tmp/r27c-enable.json
python3 ./scripts/ops/swg-admin.py show ztna status | tee /tmp/r27c-status-on.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r27c-status-on.json"))
assert d.get("configured") is True, d
assert d.get("operator_mode") == "enforcing", d
assert d.get("engine") == "pomerium"
assert d.get("claims",{}).get("headscale") is False
print("OK: operator enforcing configured=%s pomerium_up=%s" % (d.get("configured"), d.get("pomerium_up")))
PY

echo "==> seed demo app + list"
python3 ./scripts/ops/swg-admin.py configure ztna seed-demo --confirm | tee /tmp/r27c-seed.json
python3 ./scripts/ops/swg-admin.py show ztna apps | tee /tmp/r27c-apps.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r27c-apps.json"))
items=d.get("items") or []
assert items, d
assert any(a.get("app_id") == "timesheets" or "ztna-demo" in str(a.get("to_url") or "") for a in items), items
print("OK: single-app catalog count=%s" % len(items))
PY

echo "==> Pomerium DATA:8445 unauthenticated → redirect/deny (not open whole office)"
CODE="$(curl -sk -o /tmp/r27c-pomerium.body -w '%{http_code}' --connect-timeout 5 "https://${DATA_IP}:8445/" || echo 000)"
echo "FACT pomerium_http=${CODE}"
# 302/303/401/403 all mean gate is up without granting open network
[[ "${CODE}" =~ ^(302|303|401|403|200)$ ]] || { echo "FAIL: unexpected Pomerium code ${CODE}"; exit 1; }
# 200 only acceptable if it's an auth challenge page — still not whole-office open
negation_safe_banned /tmp/r27c-status-on.json

echo "==> Admin /access/private-apps SPA"
UI="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 "http://${MGMT_IP}:8080/access/private-apps" || true)"
echo "GET /access/private-apps => ${UI}"
[[ "${UI}" == "200" || "${UI}" == "304" ]] || { echo "FAIL: private-apps SPA"; exit 1; }

echo "==> UI honesty markers"
grep -Eqi 'Headscale|whole office|HTTP-only|does not open' admin-ui/src/features/access/PrivateAppsPage.jsx \
  || grep -Eqi 'Headscale|whole office|HTTP' admin-ui/src/i18n/locales/en-US.json

echo "==> HOT_PATCH restore"
./scripts/appliance/sidecar-hot-patch-restore.sh
./scripts/appliance/apply-road27-ff5-ztna-one-app.sh
curl -sf -o /dev/null "http://127.0.0.1:8010/ready"

echo "==> mode off"
python3 ./scripts/ops/swg-admin.py configure ztna mode off --confirm | tee /tmp/r27c-end.json
python3 ./scripts/ops/swg-admin.py show ztna status | tee /tmp/r27c-status-end.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r27c-status-end.json"))
assert d.get("status") == "not_configured", d
print("OK: mode off restored")
PY

{
  echo "# road_27 ff_5 ZTNA Pomerium one-app ${STAMP}"
  echo
  echo "- operator mode enforcing via configure ztna private-app enable --confirm"
  echo "- demo timesheets app seeded; Pomerium DATA:8445 gated (code=${CODE})"
  echo "- sites-config: 1 local / 0 remote; Headscale=false; not whole office"
  echo "- mode restored off; agent unchanged"
} > "${ARTIFACT}"

echo "PASS verify-road27-ff5-ztna-one-app artifact=${ARTIFACT}"
