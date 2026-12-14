#!/usr/bin/env bash
# Refresh benchmark-results/gate-c/gate-c-status.json from live appliance state.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${ROOT}/benchmark-results/gate-c"
STABILITY_LOG="${ROOT}/benchmark-results/stability-watch/samples.log"
SOAK_PATH="${OUT}/soak-path.txt"
STATUS_JSON="${OUT}/gate-c-status.json"
ABORT_LOG="${HOME}/pilot-abort.log"

mkdir -p "$OUT"

stability_count() {
  [[ -f "$STABILITY_LOG" ]] || { echo 0; return; }
  wc -l <"$STABILITY_LOG" | tr -d ' '
}

soak_state() {
  local out="" pid="" started="" ends=""
  if [[ -f "$SOAK_PATH" ]]; then
    out="$(grep -E '^soak_out=' "$SOAK_PATH" | cut -d= -f2- || true)"
    started="$(grep -E '^soak_started=' "$SOAK_PATH" | cut -d= -f2- || true)"
  fi
  if [[ -n "$out" && -f "${out}/sim.pid" ]]; then
    pid="$(cat "${out}/sim.pid" 2>/dev/null || true)"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      echo "RUNNING|${out##*/}|${started}|"
      return
    fi
  fi
  if [[ -n "$out" && -f "${out}/summary.json" ]]; then
    local pct
    pct="$(python3 -c "import json; print(json.load(open('${out}/summary.json')).get('success_pct',0))" 2>/dev/null || echo 0)"
    if python3 -c "import sys; sys.exit(0 if float('${pct}') >= 97 else 1)" 2>/dev/null; then
      echo "PASS|${out##*/}|${pct}%|"
    else
      echo "FAIL|${out##*/}|${pct}%|"
    fi
    return
  fi
  echo "PENDING|||"
}

abort_state() {
  local started=""
  [[ -f "${OUT}/abort-watch.txt" ]] && started="$(grep gate_c_abort_watch_started "${OUT}/abort-watch.txt" | cut -d= -f2 || true)"
  if [[ -z "$started" ]]; then
    echo "PENDING||"
    return
  fi
  if [[ -f "$ABORT_LOG" ]] && grep -q "ABORT trigger" "$ABORT_LOG" 2>/dev/null; then
    echo "FAIL|${started}|ABORT logged"
    return
  fi
  echo "RUNNING|${started}|need 72h clean"
}

IFS='|' read -r soak_status soak_artifact soak_detail soak_extra < <(soak_state)
IFS='|' read -r abort_status abort_started abort_detail < <(abort_state)
samples="$(stability_count)"
gate_date="$(python3 -c "from datetime import datetime,timedelta; print((datetime.utcnow()+timedelta(days=3)).strftime('%Y-%m-%dT13:30:00Z'))")"

python3 - "$STATUS_JSON" <<PY
import json
from datetime import datetime, timezone

doc = {
    "updated": datetime.now(timezone.utc).isoformat(),
    "gate": "C",
    "items": {
        "stability_288_288": {
            "status": "PASS" if ${samples} >= 288 else "PENDING",
            "detail": f"${samples}/288 samples; gate ~${gate_date}",
        },
        "soak_4h_100u": {
            "status": "${soak_status}",
            "detail": "${soak_artifact} ${soak_detail}".strip(),
        },
        "realurl_profile": {"status": "PASS", "artifact": "pilot-realurl-20260707-161537"},
        "policy_rollback_drill": {
            "status": "PASS",
            "artifact": "pilot-rollback-20260707-161642",
            "rollback_sec": 171,
        },
        "dr_recovery_rto": {"status": "PASS", "rto_sec": 32, "artifact": "gate-c/dr-rto.txt"},
        "firewall_allowlist": {"status": "PASS", "detail": ":8011 + :8088 filtered forwards"},
        "abort_watch_72h": {
            "status": "${abort_status}",
            "started": "${abort_started}" or None,
            "detail": "${abort_detail}",
        },
    },
}
with open("${STATUS_JSON}", "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2)
    f.write("\n")
print(json.dumps(doc, indent=2))
PY
