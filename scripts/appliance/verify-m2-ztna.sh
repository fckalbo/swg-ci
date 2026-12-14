#!/usr/bin/env bash
# ForceCommand-safe: M2 PR8 Pomerium / private apps smoke.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

READY="$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8010/ready || true)"
echo "==> /ready => ${READY}"
[[ "${READY}" == "200" ]] || { echo "FAIL: /ready"; exit 1; }

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"

echo "==> show ztna status"
python3 ./scripts/ops/swg-admin.py show ztna status | tee /tmp/m2-ztna-status.json
grep -q 'pomerium\|ff_ztna_enabled\|honesty\|not_configured\|degraded\|ok' /tmp/m2-ztna-status.json || {
  echo "FAIL: unexpected ztna status"
  exit 1
}

# When flag on, seed demo + list apps
if grep -q '"ff_ztna_enabled": true' /tmp/m2-ztna-status.json || grep -q '"ff_ztna_enabled":true' /tmp/m2-ztna-status.json; then
  echo "==> seed demo app"
  python3 ./scripts/ops/swg-admin.py configure ztna seed-demo --confirm
  python3 ./scripts/ops/swg-admin.py show ztna apps | tee /tmp/m2-ztna-apps.json
  grep -q 'timesheets\|ztna-demo-app\|from_url' /tmp/m2-ztna-apps.json || {
    echo "FAIL: expected demo app"
    exit 1
  }
fi

# /ready still independent if pomerium stopped (best-effort; skip if no docker perms)
if command -v docker >/dev/null 2>&1; then
  if docker ps --format '{{.Names}}' 2>/dev/null | grep -q pomerium; then
    echo "==> /ready independence (pomerium stop briefly)"
    docker stop "$(docker ps --format '{{.Names}}' | grep pomerium | head -1)" >/dev/null || true
    sleep 2
    READY2="$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8010/ready || true)"
    echo "/ready with pomerium stopped => ${READY2}"
    [[ "${READY2}" == "200" ]] || { echo "FAIL: /ready depended on pomerium"; exit 1; }
    docker start "$(docker ps -a --format '{{.Names}}' | grep pomerium | head -1)" >/dev/null || true
  fi
fi

MGMT_IP="${SWG_MGMT_IP:-192.168.122.78}"
DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  # shellcheck disable=SC1091
  set -a; source config/dynamic/appliance-lan-ip.env; set +a
  MGMT_IP="${SWG_MGMT_IP:-$MGMT_IP}"
  DATA_IP="${SWG_DATA_IP:-$DATA_IP}"
fi
UI="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 "http://${MGMT_IP}:8080/access/private-apps" || true)"
echo "GET /access/private-apps => ${UI}"
[[ "${UI}" == "200" || "${UI}" == "304" ]] || { echo "FAIL: private-apps SPA"; exit 1; }

# Compose honesty: pomerium publish must be DATA_IP-scoped (unit test also gates this).
if grep -A20 '^  pomerium:' docker-compose.lab-appliance.yml | grep -v '^#' | grep -q '0.0.0.0'; then
  echo "FAIL: pomerium compose mentions 0.0.0.0"
  exit 1
fi
if ! grep -A20 '^  pomerium:' docker-compose.lab-appliance.yml | grep -q 'SWG_DATA_IP.*8445:443'; then
  echo "FAIL: pomerium must publish \${SWG_DATA_IP}:8445:443"
  exit 1
fi

echo "verify-m2-ztna: OK"
