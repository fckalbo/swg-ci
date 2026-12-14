#!/usr/bin/env bash
# ForceCommand-safe: why CONNECT accounts.google.dz is 403.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
PROXY="${PROXY:-http://192.168.122.79:80}"
CA="${ROOT}/certs/ca.crt"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
ADMIN_JWT="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub google-dz --tenant_id global --roles admin,auditor,policy_editor \
  --audience swg-admin-api --private_key_path "${JWT_KEY}" 2>/dev/null | tail -n1)"
CLASSIFY_JWT="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub google-dz-cls --tenant_id global --roles classify \
  --audience swg-classify --private_key_path "${JWT_KEY}" 2>/dev/null | tail -n1)"
REDIS_PASS="$(docker exec swg-project-sidecar-a-1 printenv REDIS_PASSWORD 2>/dev/null || true)"
AUTH=()
if [[ -n "${REDIS_PASS}" ]]; then AUTH=(-a "$REDIS_PASS" --no-auth-warning); fi

echo "STAMP=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "FACT redis_pass_len=${#REDIS_PASS}"

redis_sm() {
  local key="$1" member="$2"
  docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" SISMEMBER "$key" "$member" 2>/dev/null | tail -1 | tr -d '\r'
}

echo "== redis SISMEMBER"
for d in accounts.google.dz google.dz www.google.dz dz accounts.google.com google.com gmail.com mail.google.com; do
  b="$(redis_sm tenant:global:swg:blocklist "$d")"
  w="$(redis_sm tenant:global:swg:whitelist "$d")"
  echo "FACT redis host=${d} block=${b} whitelist=${w}"
done

echo "== snapshot exact.json grep"
docker exec swg-project-envoy-a-1 sh -c 'ls -l /etc/envoy/policy | head -40'
for d in accounts.google.dz google.dz accounts.google.com google.com; do
  hits="$(docker exec swg-project-envoy-a-1 sh -c "grep -F -o '$d' /etc/envoy/policy/*.exact.json 2>/dev/null | wc -l" | tr -d ' \r')"
  echo "FACT exact_json_hits host=${d} count=${hits}"
done
docker exec swg-project-envoy-a-1 sh -c 'python3 -c "import json; d=json.load(open(\"/etc/envoy/policy/current.json\")); print(\"FACT snapshot\", \"v=\"+str(d.get(\"version\")), \"allow=\"+str(d.get(\"allow_count\")), \"block=\"+str(d.get(\"block_count\")), \"exact_allow=\"+str(d.get(\"exact_allow_count\")), \"exact_block=\"+str(d.get(\"exact_block_count\")), \"suffix_block=\"+str((d.get(\"suffix\") or {}).get(\"block\")), \"built=\"+str(d.get(\"built_at\")))"' 2>/dev/null \
  || docker exec swg-project-sidecar-a-1 sh -c 'python3 -c "import json; d=json.load(open(\"/etc/envoy/policy/current.json\")); print(\"FACT snapshot\", \"v=\"+str(d.get(\"version\")), \"allow=\"+str(d.get(\"allow_count\")), \"block=\"+str(d.get(\"block_count\")), \"exact_allow=\"+str(d.get(\"exact_allow_count\")), \"exact_block=\"+str(d.get(\"exact_block_count\")), \"suffix_block=\"+str((d.get(\"suffix\") or {}).get(\"block\")), \"built=\"+str(d.get(\"built_at\")))"'

echo "== sidecar suffix lookup"
docker exec swg-project-sidecar-a-1 python3 -c 'from app.edge_policy import suffix_table
hosts=["accounts.google.dz","google.dz","dz","accounts.google.com","google.com","gmail.com"]
for h in hosts:
    print("FACT suffix host=%s block=%s allow=%s shared=%s" % (h, suffix_table.lookup_block(h), suffix_table.lookup_allow(h), suffix_table.lookup_shared(h)))
t=suffix_table.get_table()
print("FACT suffix_table_count=%s version=%s" % (getattr(t,"count",None), getattr(t,"version",None)))
'

echo "== classify CONNECT/GET"
if [[ -n "${CLASSIFY_JWT}" ]]; then
  for host in accounts.google.dz google.dz accounts.google.com gmail.com mail.google.com; do
    for method in CONNECT GET; do
      curl -sS --max-time 20 -X POST "${SIDECAR}/classify" \
        -H @"$(amastan_bearer_hdr "${CLASSIFY_JWT}")" -H "Content-Type: application/json" \
        -d "{\"url\":\"https://${host}/\",\"method\":\"${method}\",\"jwt_token\":\"${CLASSIFY_JWT}\",\"channel\":\"web\"}" \
        | python3 -c 'import json,sys; d=json.load(sys.stdin); print("FACT classify method=%s host=%s verdict=%s reason=%s score=%s" % (sys.argv[1], sys.argv[2], d.get("verdict"), d.get("reason"), d.get("score")))' "${method}" "${host}" \
        || echo "FACT classify method=${method} host=${host} fail"
    done
  done
fi

echo "== CONNECT proxy body"
code="$(curl -sS -o /tmp/swg-mail-connect.body -D /tmp/swg-mail-connect.hdr -w '%{http_code}' \
  --connect-timeout 8 --max-time 20 -x "${PROXY}" -p --cacert "${CA}" \
  "https://accounts.google.dz/" || echo 000)"
echo "FACT connect_https_accounts.google.dz http=${code}"
echo -n "FACT connect_body_len="; wc -c < /tmp/swg-mail-connect.body | tr -d ' '
echo "FACT connect_body=$(tr '\n' ' ' < /tmp/swg-mail-connect.body | cut -c1-220)"
head -15 /tmp/swg-mail-connect.hdr | tr -d '\r' | sed 's/^/HDR /'

echo "== envoy logs google.dz"
docker logs --tail 4000 swg-project-envoy-a-1 2>&1 | grep -E 'google\.dz|SetSID|CONNECT blocked|accounts.google' | tail -30 || true
docker logs --tail 4000 swg-project-envoy-b-1 2>&1 | grep -E 'google\.dz|CONNECT blocked' | tail -15 || true

if [[ -n "${ADMIN_JWT}" ]]; then
  echo "== GET /admin/blocklist q=google.dz"
  curl -sS --max-time 20 -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    "${SIDECAR}/admin/blocklist?page=1&page_size=50&q=google.dz"
  echo
  echo "== GET /admin/whitelist q=google.dz"
  curl -sS --max-time 20 -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    "${SIDECAR}/admin/whitelist?page=1&page_size=50&q=google.dz"
  echo
  echo "== GET /admin/blocklist q=accounts.google"
  curl -sS --max-time 20 -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    "${SIDECAR}/admin/blocklist?page=1&page_size=50&q=accounts.google"
  echo
fi
echo "WHY_GOOGLE_DZ_DONE"
