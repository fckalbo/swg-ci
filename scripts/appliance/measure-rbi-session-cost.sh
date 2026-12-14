#!/usr/bin/env bash
# P8: what one remote-browser (Goblin) session costs on this appliance, to size the pool from data.
# Creates sessions one by one through the sidecar API (POST /admin/rbi/sessions), up to
# MAX_SESSIONS (default: the configured GOBLIN_LICENCE_MAX_SESSIONS), samples the goblin container after each,
# and ALWAYS deletes every session it created. Needs break-glass (creates sessions).
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"
RBI_MEASURE_CONTAINER="${RBI_MEASURE_CONTAINER:-swg-project-sidecar-a-1}"
SETTLE_S="${SETTLE_S:-20}"
TARGET="${RBI_MEASURE_URL:-https://example.com/}"
MAX_SESSIONS="${MAX_SESSIONS:-$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' swg-project-sidecar-a-1 | sed -n 's/^GOBLIN_LICENCE_MAX_SESSIONS=//p' | head -1)}"
MAX_SESSIONS="${MAX_SESSIONS:-2}"

TOK="$(python3 scripts/identity/generate_jwt.py --sub rbi-measure --tenant_id global --roles admin --audience swg-admin-api 2>/dev/null | tail -n1)"
[[ -n "${TOK}" ]] || { echo "FAIL: admin JWT mint failed"; exit 1; }

mem_mib() {  # goblin container memory in MiB
  docker stats --no-stream --format '{{.MemUsage}}' "${RBI_MEASURE_CONTAINER}" | awk '{
    v=$1; u=v; gsub(/[0-9.]/,"",u); gsub(/[A-Za-z]/,"",v);
    if (u=="GiB") v*=1024; else if (u=="KiB") v/=1024; else if (u=="B") v/=1048576; printf "%.0f\n", v }'
}
cpu_pct() { docker stats --no-stream --format '{{.CPUPerc}}' "${RBI_MEASURE_CONTAINER}" | tr -d '%'; }
host_avail_mib() { awk '/^MemAvailable:/ {printf "%.0f\n", $2/1024}' /proc/meminfo; }

CREATED=()
cleanup() {
  for id in "${CREATED[@]}"; do
    curl -fsS -o /dev/null -X DELETE -H @"$(amastan_bearer_hdr "${TOK}")" "${SIDECAR_URL}/admin/rbi/sessions/${id}" \
      && echo "deleted ${id}" || echo "WARN: could not delete ${id} (DELETE /admin/rbi/sessions/{id})"
  done
}
trap cleanup EXIT

base_mem="$(mem_mib)"; base_cpu="$(cpu_pct)"; base_host="$(host_avail_mib)"
echo "baseline: goblin ${base_mem} MiB, cpu ${base_cpu}%, host available ${base_host} MiB, pool max ${MAX_SESSIONS}"
printf 'n\tcreate_s\trbi_mib\tdelta_mib\trbi_cpu\thost_avail_mib\tstatus\n'
for n in $(seq 1 "${MAX_SESSIONS}"); do
  t0="$(date +%s.%N)"
  body="$(curl -sS -w '\n%{http_code}' -X POST -H @"$(amastan_bearer_hdr "${TOK}")" -H 'Content-Type: application/json' \
    "${SIDECAR_URL}/admin/rbi/sessions" -d "{\"url\": \"${TARGET}\"}")" || true
  t1="$(date +%s.%N)"
  code="$(tail -n1 <<<"${body}")"
  id="$(head -n -1 <<<"${body}" | python3 -c 'import json,sys
try: print(json.load(sys.stdin).get("rbi_session_id") or "")
except Exception: print("")')"
  [[ -n "${id}" ]] && CREATED+=("${id}")
  sleep "${SETTLE_S}"   # let the browser container start and render
  m="$(mem_mib)"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "${n}" "$(awk -v a="${t0}" -v b="${t1}" 'BEGIN {printf "%.1f", b - a}')" "${m}" "$((m - base_mem))" \
    "$(cpu_pct)" "$(host_avail_mib)" "http_${code}${id:+ id=${id}}"
  [[ -n "${id}" ]] || { echo "stop: session ${n} not created (pool full or Goblin error)"; break; }
done
echo "done — sessions are deleted on exit"
