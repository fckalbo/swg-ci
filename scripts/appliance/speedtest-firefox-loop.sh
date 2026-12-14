#!/usr/bin/env bash
# Open Firefox to a speed-test page (fast.com-style), wait for the result,
# save a screenshot, then repeat on an interval.
#
# Usage:
#   ./scripts/appliance/speedtest-firefox-loop.sh
#   SPEED_URL='http://192.168.122.1/speed/' ./scripts/appliance/speedtest-firefox-loop.sh
#   ./scripts/appliance/speedtest-firefox-loop.sh --url 'http://10.0.0.5/' --every 30 --wait 60
#
# Env / flags:
#   SPEED_URL / --url       Speed-test page (default: https://fast.com)
#   INTERVAL_MIN / --every  Minutes between runs (default: 30)
#   WAIT_SEC / --wait       Seconds to wait for the test UI to finish (default: 45)
#   OUT_DIR / --out         Screenshot directory (default: ./speedtest-screenshots)
#   KEEP_BROWSER / --keep   Leave Firefox open after each shot (default: close it)
#   ONCE / --once           Run a single capture, then exit
set -euo pipefail

SPEED_URL="${SPEED_URL:-https://fast.com}"
INTERVAL_MIN="${INTERVAL_MIN:-30}"
WAIT_SEC="${WAIT_SEC:-45}"
OUT_DIR="${OUT_DIR:-$(pwd)/speedtest-screenshots}"
KEEP_BROWSER=0
ONCE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --url)   SPEED_URL="$2"; shift 2 ;;
    --every) INTERVAL_MIN="$2"; shift 2 ;;
    --wait)  WAIT_SEC="$2"; shift 2 ;;
    --out)   OUT_DIR="$2"; shift 2 ;;
    --keep)  KEEP_BROWSER=1; shift ;;
    --once)  ONCE=1; shift ;;
    -h|--help)
      sed -n '2,20p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown arg: $1" >&2
      exit 2
      ;;
  esac
done

need() { command -v "$1" >/dev/null 2>&1 || { echo "Missing dependency: $1" >&2; exit 1; }; }
need firefox

if [[ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; then
  echo "No graphical session (DISPLAY/WAYLAND_DISPLAY unset). Run from a desktop login." >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
PROFILE_DIR="${OUT_DIR}/.firefox-profile"
mkdir -p "$PROFILE_DIR"
LOG="${OUT_DIR}/speedtest-loop.log"

take_screenshot() {
  local dest="$1"
  if command -v gnome-screenshot >/dev/null 2>&1; then
    gnome-screenshot -f "$dest"
  elif command -v scrot >/dev/null 2>&1; then
    scrot "$dest"
  elif command -v import >/dev/null 2>&1; then
    import -window root "$dest"
  elif command -v grim >/dev/null 2>&1; then
    grim "$dest"
  else
    echo "No screenshot tool found (install gnome-screenshot, scrot, grim, or imagemagick)." >&2
    return 1
  fi
}

close_firefox_profile() {
  # Close only the instance using our dedicated profile.
  pkill -f "firefox.*${PROFILE_DIR}" 2>/dev/null || true
  sleep 1
  pkill -9 -f "firefox.*${PROFILE_DIR}" 2>/dev/null || true
}

run_once() {
  local ts shot
  ts="$(date +%Y%m%d-%H%M%S)"
  shot="${OUT_DIR}/speedtest-${ts}.png"

  echo "[$(date -Iseconds)] Opening ${SPEED_URL}" | tee -a "$LOG"
  close_firefox_profile

  firefox \
    --profile "$PROFILE_DIR" \
    --no-remote \
    --new-instance \
    "$SPEED_URL" \
    >/dev/null 2>&1 &
  local ff_pid=$!

  echo "[$(date -Iseconds)] Waiting ${WAIT_SEC}s for speed test to finish..." | tee -a "$LOG"
  sleep "$WAIT_SEC"

  if ! kill -0 "$ff_pid" 2>/dev/null; then
    echo "[$(date -Iseconds)] ERROR: Firefox exited early (pid ${ff_pid})" | tee -a "$LOG"
    return 1
  fi

  take_screenshot "$shot"
  echo "[$(date -Iseconds)] Saved ${shot}" | tee -a "$LOG"

  if [[ "$KEEP_BROWSER" -eq 0 ]]; then
    close_firefox_profile
  fi
}

echo "Speed-test loop"
echo "  url:      ${SPEED_URL}"
echo "  every:    ${INTERVAL_MIN} min"
echo "  wait:     ${WAIT_SEC}s after open"
echo "  out:      ${OUT_DIR}"
echo "  once:     ${ONCE}"
echo "  keep ff:  ${KEEP_BROWSER}"
echo "Ctrl+C to stop."
echo

trap 'echo; echo "Stopped."; close_firefox_profile; exit 0' INT TERM

while true; do
  if ! run_once; then
    echo "[$(date -Iseconds)] Capture failed; will retry next interval." | tee -a "$LOG"
  fi
  [[ "$ONCE" -eq 1 ]] && break
  echo "[$(date -Iseconds)] Sleeping ${INTERVAL_MIN} minutes..." | tee -a "$LOG"
  sleep $((INTERVAL_MIN * 60))
done
