#!/usr/bin/env bash
# Keycloak :8090 pilot hardening verification (Gate A5).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LAN_IP="${SWG_LAB_IP:-192.168.122.79}"
KEYCLOAK_PORT="${PILOT_KEYCLOAK_PORT:-8090}"
PASS=0
FAIL=0
WARN=0

pass() { echo "PASS: $*"; PASS=$((PASS + 1)); }
fail() { echo "FAIL: $*" >&2; FAIL=$((FAIL + 1)); }
warn() { echo "WARN: $*" >&2; WARN=$((WARN + 1)); }

echo "==> Keycloak pilot verify ($(date -Iseconds))"

if docker ps --format '{{.Names}} {{.Status}}' 2>/dev/null | grep -qE '^swg-project-keycloak-1 Up'; then
  pass "keycloak container running"
else
  fail "keycloak container not running"
fi

img="$(docker inspect swg-project-keycloak-1 --format '{{.Config.Image}}' 2>/dev/null || echo unknown)"
if [[ "$img" == *keycloak* ]]; then
  pass "keycloak image $img"
else
  warn "keycloak image unexpected: $img"
fi

kc_env="$(docker exec swg-project-keycloak-1 printenv KC_HOSTNAME 2>/dev/null || true)"
if [[ "$kc_env" == *localhost* ]]; then
  pass "KC_HOSTNAME uses localhost ($kc_env)"
else
  warn "KC_HOSTNAME=$kc_env (prefer localhost for lab)"
fi

code_local="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:${KEYCLOAK_PORT}/" 2>/dev/null || echo 000)"
if [[ "$code_local" =~ ^(302|303|404)$ ]]; then
  pass "loopback :${KEYCLOAK_PORT} returns $code_local (not open admin)"
else
  warn "loopback :${KEYCLOAK_PORT} returns $code_local"
fi

code_lan="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://${LAN_IP}:${KEYCLOAK_PORT}/" 2>/dev/null || echo 000)"
if [[ "$code_lan" =~ ^(302|303|404)$ ]]; then
  pass "LAN :${KEYCLOAK_PORT} returns $code_lan"
elif [[ "$code_lan" == "000" ]]; then
  pass "LAN :${KEYCLOAK_PORT} refused (firewall or bind)"
else
  warn "LAN :${KEYCLOAK_PORT} returns $code_lan — review exposure"
fi

admin_code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:${KEYCLOAK_PORT}/admin/" 2>/dev/null || echo 000)"
if [[ "$admin_code" =~ ^(302|303|401|404)$ ]]; then
  pass "admin console not anonymously open ($admin_code)"
else
  fail "admin console may be exposed ($admin_code)"
fi

if sudo iptables -L DOCKER-USER -n 2>/dev/null | grep -q 'swg-pilot-firewall.*drop-8090'; then
  pass "DOCKER-USER restricts :${KEYCLOAK_PORT}"
else
  warn ":8090 not iptables-restricted — use Admin UI :5173 for pilot login this week"
fi

echo
echo "==> Keycloak verify: PASS=$PASS FAIL=$FAIL WARN=$WARN"
echo "Manual checklist: strong admin password, realm token TTL <= 15m, disable unused clients, review brute-force lockout in Keycloak admin."
[[ "$FAIL" -eq 0 ]]
