#!/usr/bin/env bash
# Start Xvfb + Fluxbox + Firefox ESR + noVNC (browser desktop for pilot testing).
set -euo pipefail

DISPLAY="${DISPLAY:-:99}"
export DISPLAY
NOVNC_PORT="${NOVNC_PORT:-6080}"
VNC_PORT="${VNC_PORT:-5900}"
SCREEN="${PILOT_CLIENT_SCREEN:-1280x720x24}"

/opt/swg-client/configure-firefox.sh

if ! pgrep -x Xvfb >/dev/null 2>&1; then
  Xvfb "$DISPLAY" -screen 0 "$SCREEN" &
  sleep 1
fi

if ! pgrep -x fluxbox >/dev/null 2>&1; then
  fluxbox &
  sleep 0.5
fi

if ! pgrep -f 'x11vnc.*-rfbport' >/dev/null 2>&1; then
  x11vnc -display "$DISPLAY" -forever -shared -rfbport "$VNC_PORT" -nopw -localhost &
  sleep 0.5
fi

if ! pgrep -f "websockify.*${NOVNC_PORT}" >/dev/null 2>&1; then
  websockify --web /usr/share/novnc "$NOVNC_PORT" "localhost:${VNC_PORT}" &
  sleep 0.5
fi

if ! pgrep -f firefox-esr >/dev/null 2>&1; then
  firefox-esr \
    --no-remote \
    --profile /opt/swg-client/firefox-profile \
    --new-window "http://example.com/" &
fi

echo "noVNC desktop ready."
echo "  Open: http://127.0.0.1:${NOVNC_PORT}/vnc.html?autoconnect=1"
echo "  PAC:  file://${PAC_OUT:-/opt/swg-client/proxy.pac}"
echo "  Proxy gateway: ${SWG_PROXY:-http://swg-haproxy:80}"

wait
