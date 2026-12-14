#!/usr/bin/env bash
# Controlled-origin load test harness — scores SWG without public internet noise.
# Does NOT mutate .env (unlike pilot-browse-1h-latency-test.sh).
#
#   PILOT_SIM_USERS=100 DURATION=1800 ./scripts/load-test/lab-controlled-origin-test.sh start
#   ./scripts/load-test/lab-controlled-origin-test.sh status
#   ./scripts/load-test/lab-controlled-origin-test.sh report
#   ./scripts/load-test/lab-controlled-origin-test.sh stop
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
# shellcheck source=/dev/null
source "${ROOT}/scripts/appliance/lab-harness-lib.sh"

OUT="${OUT_DIR:-${ROOT}/benchmark-results/controlled-origin-$(date +%Y%m%d-%H%M%S)}"
PROM_URL="${PROM_URL:-http://127.0.0.1:9090}"
USERS="${PILOT_SIM_USERS:-100}"
DURATION="${DURATION:-1800}"
WARMUP="${WARMUP_SEC:-300}"
PROXY_URL="${PROXY_URL:-http://127.0.0.1:80}"
URLS_FILE="${URLS_FILE:-${ROOT}/config/lab-controlled-origin/corpus.txt}"
PID_FILE="${OUT}/sim.pid"
START_TS_FILE="${OUT}/start_ts.txt"
SOAK_HOLD="${ROOT}/benchmark-results/gate-c/soak-hold"
SOAK_PATH_FILE="${ROOT}/benchmark-results/gate-c/soak-path.txt"

prom_snapshot() {
  local dest="$1"
  local queries=(
    'sum(swg_l1_hit_total_suffix)'
    'sum(swg_l1_hit_total_exact)'
    'sum(swg_l1_hit_total_bloom)'
    'sum(swg_l1_hit_total_miss)'
    'sum(swg_wasm_l2_shared_hit_total)'
    'sum(swg_classify_path_total)'
    'sum(http_requests_total{endpoint="/classify"})'
    'sum(swg_classify_coalesced_waiters_total)'
    'sum(envoy_cluster_upstream_rq_total{cluster_name="sidecar_cluster"})'
    'histogram_quantile(0.95, sum(rate(envoy_cluster_upstream_rq_time_bucket{cluster_name="sidecar_cluster"}[5m])) by (le))'
  )
  python3 - "$dest" "${queries[@]}" <<'PY'
import json, subprocess, sys

dest, *queries = sys.argv[1:]
rows = []
for q in queries:
    import re
    m = re.search(r"sum\(([^)]+)\)", q)
    name = (m.group(1).split("{")[0].strip() if m else q)
    if name.startswith("histogram_"):
        name = "envoy_sidecar_upstream_p95"
    try:
        out = subprocess.check_output(
            ["curl", "-sfG", "http://127.0.0.1:9090/api/v1/query", "--data-urlencode", f"query={q}"],
            text=True,
        )
        payload = json.loads(out)
        for row in payload.get("data", {}).get("result", []):
            metric = dict(row.get("metric") or {})
            metric["__name__"] = name
            metric["query"] = q
            rows.append({"metric": metric, "value": row["value"]})
    except Exception:
        continue
json.dump({"status": "success", "data": {"resultType": "vector", "result": rows}}, open(dest, "w"))
PY
}

start_test() {
  mkdir -p "$OUT"
  if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "Already running pid=$(cat "$PID_FILE") out=$OUT"
    exit 0
  fi

  echo "==> Preflight (no .env mutation)"
  SWG_ALLOW_DIRTY_QA=1 "${ROOT}/scripts/appliance/pilot-preflight.sh" || true

  if [[ "${FORCE_SIDECAR_REBUILD:-0}" == "1" ]] || ! curl -sf --max-time 3 http://127.0.0.1:8010/health >/dev/null; then
    echo "==> Ensure sidecars have multiprocess metrics (rebuild)"
    lab_sidecar_compose_load_test up -d --build sidecar-a sidecar-b sidecar-c sidecar-d
    sleep 25
  else
    echo "==> Sidecars healthy — skip rebuild (set FORCE_SIDECAR_REBUILD=1 to force)"
  fi
  lab_wait_sidecar_health
  warmup="${WARMUP_SEC:-15}"
  if [[ "$warmup" -gt 0 ]]; then
    echo "==> Warmup ${warmup}s before browse sim"
    sleep "$warmup"
  fi

  lab_start_controlled_origin
  lab_verify_controlled_origin_dns unknown-001.controlled.lab

  echo "==> Prometheus snapshot (start)"
  date +%s >"$START_TS_FILE"
  prom_snapshot "${OUT}/prom-start.json"

  mkdir -p "$(dirname "$SOAK_HOLD")"
  date -Iseconds >"$SOAK_HOLD"
  echo "soak_out=$OUT" >"$SOAK_PATH_FILE"
  echo "soak_started=$(date -Iseconds)" >>"$SOAK_PATH_FILE"

  LT_PY="${LOAD_TEST_PYTHON:-}"
  if [[ -z "$LT_PY" && -x "${ROOT}/.venv-loadtest/bin/python" ]]; then
    LT_PY="${ROOT}/.venv-loadtest/bin/python"
  fi
  LT_PY="${LT_PY:-${ROOT}/scripts/load-test/.venv/bin/python}"

  echo "==> Browse sim: users=$USERS duration=${DURATION}s corpus=$URLS_FILE python=$LT_PY"
  nohup "$LT_PY" "${ROOT}/scripts/load-test/pilot-browse-sim.py" \
    --users "$USERS" \
    --duration "$DURATION" \
    --proxy "$PROXY_URL" \
    --urls-file "$URLS_FILE" \
    --out-dir "$OUT" \
    --think-min 0.5 \
    --think-max 2.5 \
    --timeout 30 \
    >"${OUT}/sim.log" 2>&1 &
  echo $! >"$PID_FILE"
  echo "STARTED pid=$(cat "$PID_FILE") out=$OUT"
}

stop_test() {
  if [[ -f "$PID_FILE" ]]; then
    kill "$(cat "$PID_FILE")" 2>/dev/null || true
    rm -f "$PID_FILE"
    echo "STOPPED"
  fi
  rm -f "$SOAK_HOLD"
}

status_test() {
  if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "RUNNING pid=$(cat "$PID_FILE") out=$OUT"
  else
    echo "NOT RUNNING out=$OUT"
  fi
  [[ -f "${OUT}/stats.log" ]] && tail -3 "${OUT}/stats.log" || true
}

report_test() {
  local start_ts end_ts
  start_ts="$(cat "$START_TS_FILE" 2>/dev/null || echo 0)"
  end_ts="$(date +%s)"
  prom_snapshot "${OUT}/prom-end.json"
  date -Iseconds >"${OUT}/finished_at.txt"

  echo "==> Sidecar counter monotonicity (validates B: multiprocess metrics)"
  python3 "${ROOT}/scripts/load-test/check-sidecar-metrics-monotonic.py" \
    --start-ts "$start_ts" \
    --end-ts "$end_ts" \
    --json-out "${OUT}/metrics-monotonic.json" || true

  SUMMARY="${OUT}/summary.json"
  [[ -f "$SUMMARY" ]] || SUMMARY=""
  if [[ -f "${ROOT}/scripts/load-test/analyze-browse-latency.py" ]]; then
    "${PYTHON:-python3}" "${ROOT}/scripts/load-test/analyze-browse-latency.py" \
      --start-prom "${OUT}/prom-start.json" \
      --end-prom "${OUT}/prom-end.json" \
      ${SUMMARY:+--browse-summary "$SUMMARY"} \
      --duration "$DURATION" \
      --json-out "${OUT}/latency-report.json" \
      | tee "${OUT}/latency-report.txt" || true
  fi

  echo "==> Report written to $OUT"
  [[ -f "${OUT}/metrics-monotonic.json" ]] && cat "${OUT}/metrics-monotonic.json"
}

cmd="${1:-start}"
case "$cmd" in
  start) start_test ;;
  stop) stop_test ;;
  status) status_test ;;
  report)
    OUT="${OUT_DIR:-$OUT}"
    report_test
    ;;
  *)
    echo "usage: $0 {start|stop|status|report}" >&2
    exit 2
    ;;
esac
