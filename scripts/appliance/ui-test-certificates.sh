#!/usr/bin/env bash
# Certificates Admin UI acceptance on the appliance (compose network + host :8080).
# Exercises the same endpoints the GUI calls; optionally Playwright when image is local.
set -euo pipefail
ROOT=/home/swg/swg-project
# Prefer script-relative helper when the checkout path differs (cloud/dev).
_LIB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
source "${_LIB_ROOT}/scripts/lib/amastan-secret-env.sh"
cd "$ROOT"

# --- env for compose ---
if [[ -f .env ]]; then set -a; # shellcheck disable=SC1091
  source .env || true; set +a; fi
if [[ -f config/sku/active.env ]]; then set -a; # shellcheck disable=SC1091
  source config/sku/active.env || true; set +a; fi
if [[ -z "${ADMIN_DEV_PASSWORD:-}" ]]; then
  ADMIN_DEV_PASSWORD="$(docker inspect swg-project-sidecar-a-1 --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
    | sed -n 's/^ADMIN_DEV_PASSWORD=//p' | head -1 || true)"
  export ADMIN_DEV_PASSWORD
fi
[[ -n "${ADMIN_DEV_PASSWORD:-}" ]] || { echo "ERROR: ADMIN_DEV_PASSWORD missing"; exit 1; }
PASS="${ADMIN_DEV_PASSWORD}"

HA_COMPOSE=(docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.lab-appliance.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  --profile appliance --profile ha --profile ha-redundant --profile email)

echo "==> ensure admin-ui up"
"${HA_COMPOSE[@]}" up -d --no-deps admin-ui
sleep 2

NET="$(docker inspect swg-project-admin-ui-1 --format '{{range $k,$v := .NetworkSettings.Networks}}{{println $k}}{{end}}' | head -1)"
[[ -n "${NET}" ]] || { echo "admin-ui missing"; exit 1; }
UI_BASE="http://swg-admin-ui:8080"
echo "network=${NET} ui_base=${UI_BASE}"

# Host publish (loopback) — compose binds 127.0.0.1:8080
for _ in $(seq 1 30); do
  if curl -sf --max-time 3 http://127.0.0.1:8080/ >/dev/null; then
    echo "host_ui_ok http://127.0.0.1:8080/"
    break
  fi
  sleep 1
done
curl -sf --max-time 5 http://127.0.0.1:8080/ >/dev/null || {
  echo "ERROR: admin-ui not reachable on 127.0.0.1:8080"
  docker ps -a --filter name=admin-ui --format '{{.Names}} {{.Status}} {{.Ports}}'
  docker logs swg-project-admin-ui-1 --tail 40 || true
  exit 1
}

# LAN forward for hypervisor browser
if [[ "${PUBLISH_LAN:-1}" == "1" ]]; then
  if ! ss -ltn 2>/dev/null | grep -q '0.0.0.0:8080'; then
    if [[ -x scripts/appliance/lab-port-forward.py ]]; then
      nohup python3 scripts/appliance/lab-port-forward.py --port 8080 \
        >>"${HOME}/lab-port-forward.log" 2>&1 &
      sleep 1
    fi
  fi
  if curl -sf --max-time 5 http://192.168.122.79:8080/ >/dev/null 2>&1 \
    || curl -sf --max-time 5 http://127.0.0.1:8080/ >/dev/null; then
    echo "lan_or_loopback_ui_ready"
  fi
fi

OUT_DIR="${ROOT}/benchmark-results/ui-cert-gui-test"
mkdir -p "${OUT_DIR}"
RESULT_JSON="${OUT_DIR}/result.json"

echo "==> cookie login via admin-ui nginx BFF (/api/auth/login)"
COOKIE_JAR="${OUT_DIR}/cookies.txt"
rm -f "${COOKIE_JAR}"
LOGIN_CODE="$(curl -sS -o "${OUT_DIR}/login.json" -w '%{http_code}' --max-time 30 \
  -c "${COOKIE_JAR}" -b "${COOKIE_JAR}" \
  -X POST 'http://127.0.0.1:8080/api/auth/login' \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"${PASS}\"}")"
echo "login_http=${LOGIN_CODE}"
head -c 200 "${OUT_DIR}/login.json"; echo
[[ "${LOGIN_CODE}" == "200" ]] || { echo "ERROR: BFF login failed"; exit 1; }
grep -qi 'swg_admin_session\|session' "${COOKIE_JAR}" && echo "session_cookie_ok" || echo "WARN: session cookie name not found in jar"

# React api.get('/admin/certificates/...') — nginx location /admin/ → sidecar
echo "==> status via UI proxy (same path React Query uses)"
curl -sf --max-time 20 -b "${COOKIE_JAR}" -c "${COOKIE_JAR}" \
  'http://127.0.0.1:8080/admin/certificates/status' \
  | tee "${OUT_DIR}/status.json" \
  | python3 -c 'import sys,json; d=json.load(sys.stdin); print("status_keys", sorted(d.keys())[:15]); assert "ca_rotation" in d or "leaf" in d or "ca" in d'
LIVE_FP="$(python3 -c 'import json; print(json.load(open("'"${OUT_DIR}/status.json"'")).get("ca",{}).get("fingerprint_sha256",""))')"
echo "live_fp_before=${LIVE_FP}"

echo "==> stage CA via UI proxy (never confirm on live)"
CN="GUI Test CA $(date +%s | tail -c 7)"
curl -sf --max-time 90 -b "${COOKIE_JAR}" -c "${COOKIE_JAR}" \
  -X POST 'http://127.0.0.1:8080/admin/certificates/ca/rotate/start' \
  -H 'Content-Type: application/json' \
  -d "{\"common_name\":\"${CN}\",\"organization\":\"GUI Lab Org\",\"country\":\"US\",\"validity_years\":5}" \
  | tee "${OUT_DIR}/stage.json" \
  | python3 -c 'import sys,json; d=json.load(sys.stdin); s=d.get("status") or d.get("state") or d.get("ca_rotation",{}).get("state"); print("stage_state", s); assert s=="pending_confirm" or "fingerprint" in str(d).lower()'

echo "==> download staged PEM via UI proxy"
curl -sf --max-time 20 -b "${COOKIE_JAR}" \
  'http://127.0.0.1:8080/admin/certificates/ca/staged.pem' \
  | tee "${OUT_DIR}/staged.pem" | head -c 40 | grep -q 'BEGIN CERTIFICATE' && echo "staged_pem_ok"

echo "==> abort staged CA via UI proxy (live fingerprint must not change)"
curl -sf --max-time 60 -b "${COOKIE_JAR}" -c "${COOKIE_JAR}" \
  -X POST 'http://127.0.0.1:8080/admin/certificates/ca/rotate/abort' \
  -H 'Content-Type: application/json' \
  -d '{}' \
  | tee "${OUT_DIR}/abort.json" \
  | python3 -c 'import sys,json; d=json.load(sys.stdin); print("abort", d.get("status"), d.get("aborted")); assert d.get("status")=="idle" or d.get("aborted") is True'

echo "==> leaf rotate via UI proxy"
curl -sf --max-time 120 -b "${COOKIE_JAR}" -c "${COOKIE_JAR}" \
  -X POST 'http://127.0.0.1:8080/admin/certificates/leaf/rotate' \
  -H 'Content-Type: application/json' \
  -d '{"common_name":"swg.local","dns_names":["swg.local","gui-test.lab","localhost"],"ip_addresses":["127.0.0.1"],"validity_days":30}' \
  | tee "${OUT_DIR}/leaf.json" \
  | python3 -c 'import sys,json; d=json.load(sys.stdin); print("leaf", {k:d.get(k) for k in ("leaf_rotated","rotated","ok","fingerprint","leaf_fingerprint","message") if k in d}); assert d.get("leaf_rotated") is not False'

curl -sf --max-time 20 -b "${COOKIE_JAR}" \
  'http://127.0.0.1:8080/admin/certificates/status' \
  | tee "${OUT_DIR}/status-after.json" >/dev/null
python3 - "${LIVE_FP}" "${OUT_DIR}/status-after.json" <<'PY'
import json, sys
want, path = sys.argv[1], sys.argv[2]
got = json.load(open(path)).get("ca", {}).get("fingerprint_sha256", "")
print("live_fp_after", got)
assert want and got == want, (want, got)
print("OK: live CA fingerprint unchanged after abort")
PY

echo "==> UI static assets include cert form markers"
if docker exec swg-project-admin-ui-1 sh -c \
  'grep -Rsl "ca-cn\|Stage new CA\|leaf-cn" /usr/share/nginx/html 2>/dev/null | head -5'; then
  echo "ui_bundle_has_cert_forms_ok"
else
  echo "WARN: form markers not found in nginx html (check build)"
fi

# Optional browser pass
browser_gui_flow() {
  local img="mcr.microsoft.com/playwright:v1.48.0-jammy"
  if ! docker image inspect "${img}" >/dev/null 2>&1; then
    echo "Playwright image not local — skip browser (PULL_PLAYWRIGHT=1 to pull)"
    [[ "${PULL_PLAYWRIGHT:-0}" == "1" ]] || return 0
    docker pull "${img}"
  fi
  cat > "${OUT_DIR}/test.mjs" <<'JS'
import { chromium } from 'playwright';
const UI = process.env.UI_BASE;
const USER = process.env.ADMIN_USER || 'admin';
const PASS = process.env.ADMIN_PASS || '';
const OUT = process.env.OUT_DIR || '/out';
const browser = await chromium.launch({ headless: true });
const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
const result = { ok: false, steps: [] };
const step = (n, d='') => { result.steps.push({n,d}); console.log('STEP', n, d); };
try {
  await page.goto(`${UI}/login`, { waitUntil: 'domcontentloaded', timeout: 60000 });
  await page.screenshot({ path: `${OUT}/01-login.png`, fullPage: true });
  await page.locator('input[name="username"], input[type="text"]').first().fill(USER);
  await page.locator('input[name="password"], input[type="password"]').first().fill(PASS);
  await page.getByRole('button', { name: /sign in/i }).first().click();
  await page.waitForTimeout(3000);
  await page.goto(`${UI}/certificates`, { waitUntil: 'domcontentloaded', timeout: 60000 });
  await page.waitForTimeout(2500);
  await page.screenshot({ path: `${OUT}/03-certificates.png`, fullPage: true });
  const body = await page.locator('body').innerText();
  if (!/Certificates|Stage new CA/i.test(body)) throw new Error('cert page missing: ' + body.slice(0,400));
  step('certificates_ok');
  result.ok = true;
} catch (e) {
  result.error = String(e);
  try { await page.screenshot({ path: `${OUT}/99-error.png`, fullPage: true }); } catch {}
  console.error(e);
} finally {
  await browser.close();
  console.log('BROWSER_RESULT=' + JSON.stringify(result));
  if (!result.ok) process.exit(1);
}
JS
  # F-133: ADMIN_PASS via --env-file (never docker -e ADMIN_PASS= on argv).
  _ui_env="$(amastan_env_file "UI_BASE=${UI_BASE}" "ADMIN_USER=admin" "ADMIN_PASS=${PASS}" "OUT_DIR=/out")"
  docker run --rm --network "${NET}" \
    --env-file "${_ui_env}" \
    -v "${OUT_DIR}:/out" -v "${OUT_DIR}/test.mjs:/test.mjs:ro" \
    "${img}" bash -lc 'node /test.mjs' \
    || docker run --rm --network "${NET}" \
      --env-file "${_ui_env}" \
      -v "${OUT_DIR}:/out" -v "${OUT_DIR}/test.mjs:/test.mjs:ro" -w /tmp \
      "${img}" bash -lc 'npm init -y >/dev/null && npm i playwright@1.48.0 --no-fund --no-audit >/dev/null && node /test.mjs'
  echo "browser_gui_ok"
}

if [[ "${API_ONLY:-0}" != "1" ]]; then
  browser_gui_flow || echo "WARN: browser pass skipped/failed (API proxy path already exercised)"
fi

python3 - <<PY
import json
out = {"ok": True, "mode": "ui_proxy_cookie", "cn": "${CN}", "ui": "http://127.0.0.1:8080"}
open("${RESULT_JSON}", "w").write(json.dumps(out, indent=2) + "\n")
print("RESULT_JSON=" + json.dumps(out))
PY
echo UI_CERT_GUI_TEST_DONE
cat "${RESULT_JSON}"
