#!/usr/bin/env bash
# Install pilot CA trust and deploy PAC for this workstation (repeat on each pilot endpoint).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

CLIENT_DIR="${PILOT_CLIENT_DIR:-$HOME/.config/ai-swg}"
GATEWAY="${PILOT_GATEWAY:-http://127.0.0.1}"
# PAC = lab/dev (automatic URL). manual = production-style fixed host:port (GPO/MDM equivalent).
PROXY_MODE="${PILOT_PROXY_MODE:-pac}"
mkdir -p "$CLIENT_DIR"

# Parse host:port from GATEWAY for manual mode.
PROXY_HOST="${PILOT_PROXY_HOST:-}"
PROXY_PORT="${PILOT_PROXY_PORT:-}"
if [[ -z "$PROXY_HOST" || -z "$PROXY_PORT" ]]; then
  case "$GATEWAY" in
    http://*|https://*)
      PROXY_HOST="${PROXY_HOST:-$(echo "$GATEWAY" | sed -E 's#https?://([^:/]+).*#\1#')}"
      PROXY_PORT="${PROXY_PORT:-$(echo "$GATEWAY" | sed -E 's#https?://[^:/]+:([0-9]+).*#\1#')}"
      [[ "$PROXY_PORT" =~ ^[0-9]+$ ]] || PROXY_PORT=80
      ;;
    *:*)
      PROXY_HOST="${PROXY_HOST:-$(echo "$GATEWAY" | cut -d: -f1)}"
      PROXY_PORT="${PROXY_PORT:-$(echo "$GATEWAY" | cut -d: -f2)}"
      ;;
    *)
      PROXY_HOST="${PROXY_HOST:-$GATEWAY}"
      PROXY_PORT="${PROXY_PORT:-80}"
      ;;
  esac
fi

echo "==> Installing pilot CA"
"$ROOT/scripts/pilot/install-pilot-ca.sh"

echo "==> Copying PAC + CA to ${CLIENT_DIR}"
cp "$ROOT/config/pilot-proxy.pac" "$CLIENT_DIR/proxy.pac"
cp "$ROOT/certs/ca.crt" "$CLIENT_DIR/ca.crt"

PAC_URI="file://${CLIENT_DIR}/proxy.pac"

echo "==> Configuring system proxy (GNOME / ${PROXY_MODE})"
if command -v gsettings >/dev/null 2>&1 && gsettings list-schemas 2>/dev/null | grep -q org.gnome.system.proxy; then
  if [[ "$PROXY_MODE" == "manual" ]]; then
    gsettings set org.gnome.system.proxy mode 'manual'
    gsettings set org.gnome.system.proxy.http host "$PROXY_HOST"
    gsettings set org.gnome.system.proxy.http port "$PROXY_PORT"
    gsettings set org.gnome.system.proxy.https host "$PROXY_HOST"
    gsettings set org.gnome.system.proxy.https port "$PROXY_PORT"
    gsettings set org.gnome.system.proxy ignore-hosts "['localhost', '127.0.0.1', '*.local']"
    echo "OK: GNOME proxy mode=manual, ${PROXY_HOST}:${PROXY_PORT}"
  else
    gsettings set org.gnome.system.proxy mode 'auto'
    gsettings set org.gnome.system.proxy autoconfig-url "$PAC_URI"
    echo "OK: GNOME proxy mode=auto, PAC=${PAC_URI}"
  fi
else
  if [[ "$PROXY_MODE" == "manual" ]]; then
    echo "NOTE: gsettings not available — set manual proxy manually: ${PROXY_HOST}:${PROXY_PORT}"
  else
    echo "NOTE: gsettings not available — set PAC URL manually: ${PAC_URI}"
  fi
fi

# curl -x expects http://host:port
PROXY="${GATEWAY%/}"
case "$PROXY" in
  http://*|https://*) ;;
  *) PROXY="http://${PROXY}" ;;
esac
[[ "$PROXY" =~ :[0-9]+$ ]] || PROXY="${PROXY}:80"

echo "==> Verifying gateway reachability"
if curl -fsS -o /dev/null --connect-timeout 8 -x "$PROXY" "http://example.com" 2>/dev/null \
  || curl -fsS -o /dev/null --connect-timeout 5 "${GATEWAY}/" -H 'Host: health-check.local' 2>/dev/null; then
  echo "OK: gateway responds (proxy or HAProxy reachable)"
else
  echo "WARN: gateway not reachable at ${GATEWAY} — start stack: make stack-ha or make stack-ha-data" >&2
fi

cat <<EOF

Pilot client setup complete on $(hostname).

  CA cert:  ${CLIENT_DIR}/ca.crt
  PAC file: ${CLIENT_DIR}/proxy.pac
  PAC URL:  ${PAC_URI}
  Gateway:  ${GATEWAY} (HAProxy :80 / :443)
  Mode:     ${PROXY_MODE} (${PROXY_HOST}:${PROXY_PORT} when manual)

Repeat on every pilot endpoint:
  cd ${ROOT} && SETUP_PILOT_CLIENT=1 make pilot-bootstrap

Production-style manual proxy (address + port, no PAC):
  PILOT_PROXY_MODE=manual PILOT_GATEWAY=http://<swg-ip>:80 ./scripts/pilot/setup-pilot-client.sh

Chromium-family browsers (Chrome, Edge, Brave, Opera): use system proxy or GPO → same path as Chromium E2E.
Firefox: import ${CLIENT_DIR}/ca.crt if HTTPS MITM pages show cert warnings.
Safari/macOS: MDM/Web Content Filter or explicit proxy ${PROXY_HOST}:${PROXY_PORT} + deploy pilot CA.

EOF
