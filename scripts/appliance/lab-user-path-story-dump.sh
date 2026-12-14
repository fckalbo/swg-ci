#!/usr/bin/env bash
# ForceCommand-safe: dump traffic-requests + Loki log queries for lab user-path story.
# Usage: lab-user-path-story-dump.sh [needle ...]
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${OUT_DIR:-$ROOT/benchmark-results/lab-user-path-story-${STAMP}}"
mkdir -p "${OUT_DIR}"

ADMIN_JWT="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub "lab-user-path-story" --tenant_id global --roles admin,auditor \
  --audience swg-admin-api --private_key_path "${JWT_KEY}" 2>/dev/null | tail -n1)"
[[ -n "${ADMIN_JWT}" ]] || { echo "FAIL: admin JWT mint failed" >&2; exit 1; }

NEEDLES=("$@")
if [[ ${#NEEDLES[@]} -eq 0 ]]; then
  NEEDLES=(example.com wikipedia.org github.com cloudflare.com qa-block)
fi

echo "STAMP=${STAMP}"
echo "OUT_DIR=${OUT_DIR}"
echo "NEEDLES=${NEEDLES[*]}"

echo "==> GET /api/dashboard/traffic-requests hours=24 limit=500 exclude_noise=false"
curl -sS --max-time 30 -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
  "${SIDECAR}/api/dashboard/traffic-requests?hours=24&limit=500&exclude_noise=false&channel=all" \
  >"${OUT_DIR}/traffic-requests.json" || true
python3 - "${OUT_DIR}/traffic-requests.json" "${OUT_DIR}/traffic-matching.tsv" "${NEEDLES[@]}" <<'PY'
import json, sys
path, tsv_path = sys.argv[1], sys.argv[2]
needles = [n.lower() for n in sys.argv[3:]]
try:
    data = json.load(open(path))
except Exception as e:
    print("FACT traffic_parse=error", e)
    raise SystemExit(0)
items = data.get("items") or []
print("FACT traffic_count=%s has_more=%s" % (len(items), data.get("has_more")))
print("STATUS\ttimestamp\tuser_id\tclient_ip\tdestination\turl\tverdict")
open(tsv_path, "w").write("timestamp\tuser_id\tclient_ip\tdestination\turl\tverdict\n")
matched = 0
for it in items:
    hay = " ".join(str(it.get(k) or "") for k in ("url", "destination", "user_id", "client_ip")).lower()
    if not any(n in hay for n in needles):
        continue
    matched += 1
    row = "\t".join(str(it.get(k) or "") for k in ("timestamp", "user_id", "client_ip", "destination", "url", "verdict"))
    print(row)
    with open(tsv_path, "a") as f:
        f.write(row + "\n")
print("FACT traffic_matched=%s" % matched)
# dest_ip presence
has_dest_ip = sum(1 for it in items if it.get("dest_ip") not in (None, "", []))
print("FACT traffic_items_with_dest_ip=%s / %s keys_sample=%s" % (
    has_dest_ip, len(items), sorted({k for it in items[:5] for k in it.keys()})))
PY

echo "==> API search=example.com (user_id/client_ip filter only)"
curl -sS --max-time 20 -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
  --get "${SIDECAR}/api/dashboard/traffic-requests" \
  --data-urlencode "hours=24" --data-urlencode "limit=20" \
  --data-urlencode "search=example.com" \
  >"${OUT_DIR}/traffic-search-example.com.json" || true
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("FACT search_example_count=%s" % len(d.get("items") or []))' \
  "${OUT_DIR}/traffic-search-example.com.json" || echo "FACT search_example_count=parse_error"

echo "==> API search=192.168.122.21"
curl -sS --max-time 20 -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
  --get "${SIDECAR}/api/dashboard/traffic-requests" \
  --data-urlencode "hours=24" --data-urlencode "limit=50" \
  --data-urlencode "search=192.168.122.21" \
  >"${OUT_DIR}/traffic-search-lan.json" || true
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("FACT search_lan_count=%s" % len(d.get("items") or []))' \
  "${OUT_DIR}/traffic-search-lan.json" || echo "FACT search_lan_count=parse_error"

echo "==> GET /api/logs/services"
curl -sS --max-time 15 -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
  "${SIDECAR}/api/logs/services" >"${OUT_DIR}/log-services.json" || true
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("FACT log_services=%s" % ",".join(d.get("services") or []))' \
  "${OUT_DIR}/log-services.json" || echo "FACT log_services=parse_error"

SERVICES="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("\n".join(d.get("services") or []))' \
  "${OUT_DIR}/log-services.json" 2>/dev/null || true)"
# Prefer sidecar / envoy / haproxy names when present.
PICK=""
while IFS= read -r s; do
  [[ -z "${s}" ]] && continue
  case "${s}" in
    *sidecar*|*envoy*|*haproxy*|sidecar|envoy|haproxy) PICK="${PICK} ${s}" ;;
  esac
done <<<"${SERVICES}"
if [[ -z "${PICK// /}" ]]; then
  PICK="$(printf '%s\n' "${SERVICES}" | head -3 | tr '\n' ' ')"
fi
echo "FACT log_query_services=${PICK}"

for svc in ${PICK}; do
  for needle in "${NEEDLES[@]}"; do
    safe="$(printf '%s' "${svc}" | tr '/ ' '__')"
    out="${OUT_DIR}/logs-${safe}-${needle}.json"
    echo "==> GET /api/logs/query service=${svc} search=${needle} minutes=120"
    curl -sS --max-time 25 -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
      --get "${SIDECAR}/api/logs/query" \
      --data-urlencode "service=${svc}" \
      --data-urlencode "search=${needle}" \
      --data-urlencode "minutes=120" \
      --data-urlencode "limit=30" \
      >"${out}" || true
    python3 - "${out}" "${svc}" "${needle}" <<'PY'
import json, sys
path, svc, needle = sys.argv[1:4]
try:
    d = json.load(open(path))
except Exception:
    print("FACT logs service=%s search=%s parse_error" % (svc, needle))
    raise SystemExit(0)
lines = d.get("lines") or []
print("FACT logs service=%s search=%s n=%s has_more=%s" % (svc, needle, len(lines), d.get("has_more")))
for line in lines[:8]:
    if isinstance(line, dict):
        txt = (line.get("line") or line.get("text") or json.dumps(line, default=str))[:240]
        print("LOG\t%s\t%s\t%s" % (svc, needle, txt.replace("\n"," ")))
    else:
        print("LOG\t%s\t%s\t%s" % (svc, needle, str(line)[:240].replace("\n"," ")))
PY
  done
done

echo "STORY_DUMP_DONE ${OUT_DIR}"
