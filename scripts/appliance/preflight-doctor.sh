#!/usr/bin/env bash
# ForceCommand-safe: road_26 / ff_1 production-harden doctor (lab-verified, not production sign-off).
# Aggregates Envoy :80 preflight, sidecar /ready, HOT_PATCH list presence.
# Does NOT couple /ready to ClamAV/Blocky/Pomerium/OPA. Does NOT run repair-envoy-proxy.sh.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
PROXY="${ENVOY_LAN_PROXY_URL:-http://${DATA_IP}:80}"
OUT="${PREFLIGHT_DOCTOR_OUT:-/tmp/preflight-doctor.json}"

envoy_state="unknown"
envoy_http=0
if curl -sf --max-time 8 -x "${PROXY}" "http://example.com/" >/dev/null 2>&1; then
  envoy_state="ok"
  envoy_http=200
elif [[ -x scripts/appliance/preflight-envoy-listeners.sh ]]; then
  if ./scripts/appliance/preflight-envoy-listeners.sh >/tmp/preflight-envoy.out 2>&1; then
    envoy_state="restored"
    envoy_http=200
  else
    envoy_state="degraded"
    envoy_http=0
    echo "WARN: Envoy :80 preflight degraded (informational for lab NOSRV)" >&2
  fi
else
  envoy_state="missing_script"
fi

ready_http=0
if curl -sf -o /dev/null "http://127.0.0.1:8010/ready"; then
  ready_http=200
fi

missing_hp=()
for need in \
  app/m3/ai_safe.py \
  app/proxy_compliance/routes.py \
  app/dns/admin_routes.py \
  app/webhooks/notify.py \
  app/phish/routes.py
do
  grep -qF "$need" scripts/appliance/sidecar-recreate.sh || missing_hp+=("$need")
done
hot_patch_ok=1
[[ ${#missing_hp[@]} -eq 0 ]] || hot_patch_ok=0

MISSING_JSON="$(printf '%s\n' "${missing_hp[@]+"${missing_hp[@]}"}" | python3 -c 'import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))')"

python3 - "$OUT" "$PROXY" "$envoy_state" "$envoy_http" "$ready_http" "$hot_patch_ok" "$MISSING_JSON" <<'PY'
import json, sys
out, proxy, estate, ehttp, ready, hp_ok, missing = sys.argv[1:8]
doc = {
    "doctor": "preflight-doctor",
    "lab_verified_only": True,
    "production_sign_off": False,
    "honesty": (
        "Lab-verified hardening helper. Does not claim Fully secure. "
        "Does not claim guaranteed DNS filtering. "
        "/ready stays independent of ClamAV, Blocky, Pomerium, and OPA. "
        "Envoy :80 may be degraded under ForceCommand NOSRV — informational."
    ),
    "claims": {
        "fully_secure": False,
        "guaranteed_dns_filtering": False,
        "ready_coupled_to_optional_sensors": False,
        "production_certified": False,
    },
    "envoy_proxy": {"url": proxy, "state": estate, "http": int(ehttp)},
    "sidecar_ready_http": int(ready),
    "hot_patch_list_ok": bool(int(hp_ok)),
    "hot_patch_missing": json.loads(missing),
    "ops": {
        "recreate": "scripts/appliance/sidecar-recreate.sh",
        "restore_only": "scripts/appliance/sidecar-hot-patch-restore.sh",
        "siem_fieldmap": "docs/ops/siem-fieldmap.md",
    },
}
open(out, "w").write(json.dumps(doc, indent=2) + "\n")
print(json.dumps(doc, indent=2))
if doc["sidecar_ready_http"] != 200:
    raise SystemExit("FAIL: sidecar /ready not 200")
if not doc["hot_patch_list_ok"]:
    raise SystemExit("FAIL: HOT_PATCH list missing required modules: %s" % doc["hot_patch_missing"])
print("PASS preflight-doctor (lab-verified; not production sign-off)")
PY
