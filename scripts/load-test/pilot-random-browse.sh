#!/usr/bin/env bash
# Random public-site browse test — one random GET every N seconds via SWG proxy.
#
#   ./scripts/load-test/pilot-random-browse.sh start
#   ./scripts/load-test/pilot-random-browse.sh stop
#   ./scripts/load-test/pilot-random-browse.sh status
#   BROWSE_INTERVAL=5 ./scripts/load-test/pilot-random-browse.sh foreground
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

PROXY_URL="${PROXY_URL:-http://127.0.0.1:80}"
BROWSE_INTERVAL="${BROWSE_INTERVAL:-5}"
BROWSE_WORKERS="${BROWSE_WORKERS:-1}"
SITES_FILE="${SITES_FILE:-${ROOT}/config/random-browse-sites.txt}"
OUT_DIR="${OUT_DIR:-${ROOT}/benchmark-results/pilot-random-browse}"
PID_FILE="${PID_FILE:-${OUT_DIR}/pilot-random-browse.pid}"
LOG_FILE="${LOG_FILE:-${OUT_DIR}/pilot-random-browse.log}"
PYTHON="${PYTHON:-${ROOT}/sidecar/.venv/bin/python}"

if [[ ! -x "$PYTHON" ]] || ! "$PYTHON" -c "import aiohttp" 2>/dev/null; then
  PILOT_VENV="${PILOT_VENV:-${ROOT}/benchmark-results/pilot-browse-venv}"
  if [[ ! -x "${PILOT_VENV}/bin/python" ]]; then
    python3 -m venv "$PILOT_VENV"
    "${PILOT_VENV}/bin/pip" install -q aiohttp
  fi
  PYTHON="${PILOT_VENV}/bin/python"
fi

start_sim() {
  mkdir -p "$OUT_DIR"
  if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "OK: already running pid=$(cat "$PID_FILE")"
    exit 0
  fi
  if [[ ! -s "$SITES_FILE" ]]; then
    echo "FAIL: sites file missing or empty: $SITES_FILE" >&2
    exit 1
  fi
  echo "==> random browse interval=${BROWSE_INTERVAL}s workers=$BROWSE_WORKERS proxy=$PROXY_URL"
  PYTHONUNBUFFERED=1 nohup "$PYTHON" "${ROOT}/scripts/load-test/pilot-random-browse.py" \
    --sites-file "$SITES_FILE" \
    --proxy "$PROXY_URL" \
    --interval "$BROWSE_INTERVAL" \
    --workers "$BROWSE_WORKERS" \
    --out-dir "$OUT_DIR" \
    >>"$LOG_FILE" 2>&1 &
  echo $! >"$PID_FILE"
  sleep 2
  if kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "OK: random browse pid=$(cat "$PID_FILE") log=$LOG_FILE"
    echo "    tail -f $LOG_FILE"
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
    echo "OK: stopped random browse"
  else
    echo "OK: not running"
  fi
}

status_sim() {
  if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "RUNNING pid=$(cat "$PID_FILE") interval=${BROWSE_INTERVAL}s"
    tail -3 "$OUT_DIR/stats.log" 2>/dev/null || tail -5 "$LOG_FILE" 2>/dev/null || true
  else
    echo "STOPPED"
  fi
}

foreground_sim() {
  exec env PYTHONUNBUFFERED=1 "$PYTHON" "${ROOT}/scripts/load-test/pilot-random-browse.py" \
    --sites-file "$SITES_FILE" \
    --proxy "$PROXY_URL" \
    --interval "$BROWSE_INTERVAL" \
    --workers "$BROWSE_WORKERS" \
    --out-dir "$OUT_DIR"
}

cmd="${1:-start}"
case "$cmd" in
  start) start_sim ;;
  stop) stop_sim ;;
  status) status_sim ;;
  foreground) foreground_sim ;;
  *)
    echo "usage: $0 {start|stop|status|foreground}" >&2
    exit 2
    ;;
esac
