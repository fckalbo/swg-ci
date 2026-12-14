#!/usr/bin/env bash
# Pilot browse simulation — Brave history → N synthetic users via SWG proxy.
#
#   ./scripts/load-test/pilot-browse-sim.sh start    # background (continuous)
#   ./scripts/load-test/pilot-browse-sim.sh stop
#   ./scripts/load-test/pilot-browse-sim.sh status
#   ./scripts/load-test/pilot-browse-sim.sh foreground
#   REFRESH_HISTORY=1 ./scripts/load-test/pilot-browse-sim.sh start
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

PROXY_URL="${PROXY_URL:-http://192.168.122.79:80}"
PILOT_SIM_USERS="${PILOT_SIM_USERS:-3}"
THINK_MIN="${THINK_MIN:-3}"
THINK_MAX="${THINK_MAX:-12}"
URLS_FILE="${URLS_FILE:-${ROOT}/benchmark-results/pilot-browse-urls.txt}"
OUT_DIR="${OUT_DIR:-${ROOT}/benchmark-results/pilot-browse-sim}"
PID_FILE="${PID_FILE:-${OUT_DIR}/pilot-browse-sim.pid}"
LOG_FILE="${LOG_FILE:-${OUT_DIR}/pilot-browse-sim.log}"
PYTHON="${PYTHON:-${ROOT}/sidecar/.venv/bin/python}"

if [[ ! -x "$PYTHON" ]] || ! "$PYTHON" -c "import aiohttp" 2>/dev/null; then
  PILOT_VENV="${PILOT_VENV:-${ROOT}/benchmark-results/pilot-browse-venv}"
  if [[ ! -x "${PILOT_VENV}/bin/python" ]]; then
    python3 -m venv "$PILOT_VENV"
    "${PILOT_VENV}/bin/pip" install -q aiohttp
  fi
  PYTHON="${PILOT_VENV}/bin/python"
fi

export_urls() {
  mkdir -p "$(dirname "$URLS_FILE")"
  "$PYTHON" "${ROOT}/scripts/load-test/extract-brave-history.py" \
    -o "$URLS_FILE" --limit "${HISTORY_LIMIT:-1200}"
}

start_sim() {
  mkdir -p "$OUT_DIR"
  if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "OK: already running pid=$(cat "$PID_FILE")"
    exit 0
  fi
  if [[ ! -s "$URLS_FILE" || "${REFRESH_HISTORY:-0}" == "1" ]]; then
    echo "==> exporting Brave history"
    export_urls
  fi
  echo "==> starting browse sim users=$PILOT_SIM_USERS proxy=$PROXY_URL"
  PYTHONUNBUFFERED=1 nohup "$PYTHON" "${ROOT}/scripts/load-test/pilot-browse-sim.py" \
    --urls-file "$URLS_FILE" \
    --proxy "$PROXY_URL" \
    --users "$PILOT_SIM_USERS" \
    --think-min "$THINK_MIN" \
    --think-max "$THINK_MAX" \
    --duration 0 \
    --out-dir "$OUT_DIR" \
    >>"$LOG_FILE" 2>&1 &
  echo $! >"$PID_FILE"
  sleep 2
  if kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "OK: pilot browse sim pid=$(cat "$PID_FILE") log=$LOG_FILE"
    echo "    tail -f $LOG_FILE"
    echo "    stats: $OUT_DIR/stats.log"
  else
    echo "FAIL: process exited — see $LOG_FILE" >&2
    tail -20 "$LOG_FILE" >&2 || true
    exit 1
  fi
}

stop_sim() {
  if [[ -f "$PID_FILE" ]]; then
    pid="$(cat "$PID_FILE")"
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      sleep 2
      kill -9 "$pid" 2>/dev/null || true
    fi
    rm -f "$PID_FILE"
    echo "OK: stopped browse sim"
  else
    echo "OK: not running"
  fi
}

status_sim() {
  if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "RUNNING pid=$(cat "$PID_FILE")"
    tail -3 "$OUT_DIR/stats.log" 2>/dev/null || tail -3 "$LOG_FILE" 2>/dev/null || true
  else
    echo "STOPPED"
  fi
}

foreground_sim() {
  if [[ ! -s "$URLS_FILE" || "${REFRESH_HISTORY:-0}" == "1" ]]; then
    export_urls
  fi
  exec "$PYTHON" "${ROOT}/scripts/load-test/pilot-browse-sim.py" \
    --urls-file "$URLS_FILE" \
    --proxy "$PROXY_URL" \
    --users "$PILOT_SIM_USERS" \
    --think-min "$THINK_MIN" \
    --think-max "$THINK_MAX" \
    --duration "${DURATION:-0}" \
    --out-dir "$OUT_DIR"
}

cmd="${1:-start}"
case "$cmd" in
  start) start_sim ;;
  stop) stop_sim ;;
  status) status_sim ;;
  foreground) foreground_sim ;;
  export) export_urls ;;
  *)
    echo "usage: $0 {start|stop|status|foreground|export}" >&2
    exit 2
    ;;
esac
