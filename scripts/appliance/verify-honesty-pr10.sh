#!/usr/bin/env bash
# ForceCommand-safe: PR10 honesty/CI gate smoke (accumulate M1–M3 must-nots).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

READY="$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8010/ready || true)"
echo "==> /ready => ${READY}"
[[ "${READY}" == "200" ]] || { echo "FAIL: /ready"; exit 1; }

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"

echo "==> show honesty"
python3 ./scripts/ops/swg-admin.py show honesty | tee /tmp/pr10-honesty.json
grep -q '"pack": "pr10"\|"pack":"pr10"' /tmp/pr10-honesty.json
grep -q '"shipped": false\|"shipped":false' /tmp/pr10-honesty.json
grep -Eqi 'Fully secure|Protected estate' /tmp/pr10-honesty.json && {
  echo "FAIL: honesty copy must not claim Fully secure / Protected estate"
  exit 1
}

echo "==> compose static gates"
if grep -R --include='docker-compose*.yml' -n 'SCAN_FAIL_MODE=block' . 2>/dev/null | grep -v ':#' | grep -q .; then
  echo "FAIL: SCAN_FAIL_MODE=block present"
  exit 1
fi
# Extract a single service block (stop at next top-level service key) so -A N
# cannot bleed into pomerium/blocky ports: lines.
_svc_block() {
  local name="$1"
  awk -v n="${name}" '
    $0 ~ "^  " n ":" {grab=1; next}
    grab && /^  [a-zA-Z0-9_-]+:/ {exit}
    grab && $0 !~ /^[[:space:]]*#/ {print}
  ' docker-compose.lab-appliance.yml
}
if _svc_block clamav | grep -q 'ports:'; then
  echo "FAIL: clamav must not publish ports"
  exit 1
fi
if _svc_block opa | grep -q 'ports:'; then
  echo "FAIL: opa must not publish ports"
  exit 1
fi
if _svc_block blocky | grep -q '0.0.0.0:4000'; then
  echo "FAIL: Blocky API must not bind 0.0.0.0:4000"
  exit 1
fi
if grep -R --include='docker-compose*.yml' -nE '^\s+dns:\s*\[\s*blocky' . 2>/dev/null | grep -q .; then
  echo "FAIL: dns: [blocky] present"
  exit 1
fi
if grep -R --include='docker-compose*.yml' -nE '^\s+headscale:\s*$' . 2>/dev/null | grep -q .; then
  echo "FAIL: headscale service present"
  exit 1
fi

echo "==> CLI never offers configure agent"
HELP="$(python3 ./scripts/ops/swg-admin.py configure --help || true)"
echo "${HELP}" | grep -Eqi '(^|[[:space:]])agent([[:space:]]|$)' && {
  echo "FAIL: configure agent must not exist"
  exit 1
}

echo "==> mutate without --confirm fails"
if python3 ./scripts/ops/swg-admin.py configure packs import-demo >/tmp/pr10-confirm.err 2>&1; then
  echo "FAIL: packs import-demo without --confirm should fail"
  exit 1
fi
grep -qi 'confirm' /tmp/pr10-confirm.err

MGMT_IP="${SWG_MGMT_IP:-192.168.122.78}"
if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  # shellcheck disable=SC1091
  set -a; source config/dynamic/appliance-lan-ip.env; set +a
  MGMT_IP="${SWG_MGMT_IP:-$MGMT_IP}"
fi
code="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 "http://${MGMT_IP}:8080/honesty" || true)"
echo "GET /honesty => ${code}"
[[ "${code}" == "200" || "${code}" == "304" ]] || { echo "FAIL: SPA /honesty"; exit 1; }

echo "verify-honesty-pr10: OK"
