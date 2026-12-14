#!/usr/bin/env bash
# 1-hour browse load test with L1/L2/sidecar latency report.
#
#   PILOT_SIM_USERS=100 ./scripts/load-test/pilot-browse-1h-latency-test.sh start
#   ./scripts/load-test/pilot-browse-1h-latency-test.sh status
#   ./scripts/load-test/pilot-browse-1h-latency-test.sh report   # after finish
#   ./scripts/load-test/pilot-browse-1h-latency-test.sh stop
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

OUT="${OUT_DIR:-${ROOT}/benchmark-results/pilot-browse-1h-100u}"
PROM_URL="${PROM_URL:-http://127.0.0.1:9090}"
USERS="${PILOT_SIM_USERS:-100}"
DURATION="${DURATION:-3600}"
PROXY_URL="${PROXY_URL:-http://127.0.0.1:80}"
URLS_FILE="${URLS_FILE:-${ROOT}/benchmark-results/pilot-browse-urls.txt}"
PID_FILE="${OUT}/sim.pid"
MON_PID="${OUT}/monitor.pid"

HA_COMPOSE='docker compose -p swg-project -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.lab-appliance.yml -f docker-compose.stabilization.yml -f compose/archive/docker-compose.email.yml -f compose/archive/docker-compose.ha-data.yml --profile appliance --profile ha --profile ha-redundant --profile email'

prom_snapshot() {
  local dest="$1"
  local queries=(
    'swg_l1_hit_total_suffix'
    'swg_l1_hit_total_exact'
    'swg_l1_hit_total_bloom'
    'swg_l1_hit_total_miss'
    'swg_wasm_l2_shared_hit_total'
    'swg_classify_path_total'
    'http_requests_total{endpoint="/classify"}'
    'swg_request_duration_seconds_sum'
    'swg_request_duration_seconds_count'
    'nv_inference_request_success'
    'nv_inference_request_duration_us_sum'
    'nv_inference_request_duration_us_count'
  )
  python3 - "$dest" "${queries[@]}" <<'PY'
import json, subprocess, sys
dest, *queries = sys.argv[1:]
rows = []
for q in queries:
    try:
        out = subprocess.check_output(
            ["curl", "-sf", "http://127.0.0.1:9090/api/v1/query", "--data-urlencode", f"query={q}"],
            text=True,
        )
        payload = json.loads(out)
        rows.extend(payload.get("data", {}).get("result", []))
    except Exception:
        continue
json.dump({"status": "success", "data": {"resultType": "vector", "result": rows}}, open(dest, "w"))
PY
}

start_test() {
  mkdir -p "$OUT"
  if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "Already running pid=$(cat "$PID_FILE")"
    exit 0
  fi

  echo "==> Preflight"
  SWG_ALLOW_DIRTY_QA=1 "${ROOT}/scripts/appliance/pilot-preflight.sh" || true

  echo "==> Enable classify timing + raise rate limit for ${USERS} users"
  if grep -q '^LOG_CLASSIFY_TIMING=' .env 2>/dev/null; then
    sed -i 's/^LOG_CLASSIFY_TIMING=.*/LOG_CLASSIFY_TIMING=1/' .env
  else
    echo 'LOG_CLASSIFY_TIMING=1' >>.env
  fi
  if grep -q '^CLASSIFY_RATE_LIMIT_RPS=' .env; then
    sed -i "s/^CLASSIFY_RATE_LIMIT_RPS=.*/CLASSIFY_RATE_LIMIT_RPS=${CLASSIFY_RATE_LIMIT_RPS:-800}/" .env
  else
    echo "CLASSIFY_RATE_LIMIT_RPS=${CLASSIFY_RATE_LIMIT_RPS:-800}" >>.env
  fi
  eval "$HA_COMPOSE up -d --force-recreate sidecar-a sidecar-b sidecar-c sidecar-d" >/dev/null
  sleep 25

  echo "==> Prometheus snapshot (start)"
  prom_snapshot "${OUT}/prom-start.json"
  date -Iseconds >"${OUT}/started_at.txt"

  echo "==> Dataplane monitor (every 60s)"
  cat >"${OUT}/monitor.sh" <<MON
#!/bin/bash
OUT="$OUT"
source "$ROOT/scripts/appliance/pilot-dataplane-probe.sh"
end=\$((SECONDS+${DURATION}+120))
while [[ \$SECONDS -lt \$end ]]; do
  ts=\$(date -Iseconds)
  code=\$(curl -s -o /dev/null -w '%{http_code}' --proxy http://127.0.0.1:80 http://example.com/ --max-time 10 2>/dev/null || echo 000)
  ea=\$(docker inspect swg-project-envoy-a-1 --format '{{.State.Health.Status}}' 2>/dev/null || echo ?)
  echo "\$ts proxy=\$code envoy_a=\$ea" >>"\$OUT/dataplane.log"
  sleep 60
done
MON
  chmod +x "${OUT}/monitor.sh"
  nohup "${OUT}/monitor.sh" >>"${OUT}/monitor-wrapper.log" 2>&1 &
  echo $! >"$MON_PID"

  echo "==> Browse sim: users=${USERS} duration=${DURATION}s proxy=${PROXY_URL}"
  PYTHON="${PYTHON:-python3}"
  if ! "$PYTHON" -c "import aiohttp" 2>/dev/null; then
    PILOT_VENV="${PILOT_VENV:-${ROOT}/benchmark-results/pilot-browse-venv}"
    if [[ ! -x "${PILOT_VENV}/bin/python" ]] || ! "${PILOT_VENV}/bin/python" -c "import aiohttp" 2>/dev/null; then
      if python3 -m venv "$PILOT_VENV" 2>/dev/null; then
        "${PILOT_VENV}/bin/pip" install -q aiohttp
      else
        pip3 install --user aiohttp -q 2>/dev/null || true
        PYTHON="python3"
      fi
    fi
    if [[ -x "${PILOT_VENV}/bin/python" ]] && "${PILOT_VENV}/bin/python" -c "import aiohttp" 2>/dev/null; then
      PYTHON="${PILOT_VENV}/bin/python"
    fi
  fi
  [[ -s "$URLS_FILE" ]] || "${PYTHON}" "${ROOT}/scripts/load-test/extract-brave-history.py" -o "$URLS_FILE" --limit 1200 2>/dev/null || true
  [[ -s "$URLS_FILE" ]] || cp "${ROOT}/config/random-browse-sites.txt" "$URLS_FILE"

  nohup env PYTHONUNBUFFERED=1 \
    "$PYTHON" "${ROOT}/scripts/load-test/pilot-browse-sim.py" \
    --urls-file "$URLS_FILE" \
    --proxy "$PROXY_URL" \
    --users "$USERS" \
    --think-min "${THINK_MIN:-1}" \
    --think-max "${THINK_MAX:-5}" \
    --duration "$DURATION" \
    --report-sec 60 \
    --out-dir "$OUT" \
    >>"${OUT}/run.log" 2>&1 &
  echo $! >"$PID_FILE"
  sleep 3
  kill -0 "$(cat "$PID_FILE")" && echo "STARTED out=$OUT pid=$(cat "$PID_FILE")" || { tail -20 "${OUT}/run.log"; exit 1; }
}

stop_test() {
  [[ -f "$PID_FILE" ]] && kill "$(cat "$PID_FILE")" 2>/dev/null || true
  [[ -f "$MON_PID" ]] && kill "$(cat "$MON_PID")" 2>/dev/null || true
  rm -f "$PID_FILE" "$MON_PID"
  echo "Stopped"
}

status_test() {
  if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "RUNNING pid=$(cat "$PID_FILE")"
  else
    echo "STOPPED"
  fi
  tail -2 "${OUT}/stats.log" 2>/dev/null || true
  tail -2 "${OUT}/dataplane.log" 2>/dev/null || true
}

report_test() {
  echo "==> Prometheus snapshot (end)"
  prom_snapshot "${OUT}/prom-end.json"
  date -Iseconds >"${OUT}/finished_at.txt"

  echo "==> Collect classify_timing logs from sidecars"
  : >"${OUT}/classify-timing.log"
  for c in swg-project-sidecar-b-1 swg-project-sidecar-c-1 swg-project-sidecar-d-1; do
    docker logs "$c" 2>&1 | grep -F 'classify_timing' >>"${OUT}/classify-timing.log" || true
  done

  SUMMARY="${OUT}/summary.json"
  [[ -f "$SUMMARY" ]] || SUMMARY=""
  "${PYTHON:-python3}" "${ROOT}/scripts/load-test/analyze-browse-latency.py" \
    --start-prom "${OUT}/prom-start.json" \
    --end-prom "${OUT}/prom-end.json" \
    ${SUMMARY:+--browse-summary "$SUMMARY"} \
    --timing-log "${OUT}/classify-timing.log" \
    --duration "$DURATION" \
    --json-out "${OUT}/latency-report.json" \
    | tee "${OUT}/latency-report.txt"
}

cmd="${1:-start}"
case "$cmd" in
  start) start_test ;;
  stop) stop_test ;;
  status) status_test ;;
  report) report_test ;;
  *)
    echo "usage: $0 {start|stop|status|report}" >&2
    exit 2
    ;;
esac
