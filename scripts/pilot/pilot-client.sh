#!/usr/bin/env bash
# Manage the Docker-based SWG pilot client (simulated end-user workstation).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

PROJECT="${COMPOSE_PROJECT_NAME:-swg-project}"
ACTION="${1:-help}"
shift || true

compose() {
  docker compose -p "$PROJECT" "$@"
}

detect_proxy() {
  if docker ps --format '{{.Names}}' | grep -q "${PROJECT}-haproxy-1"; then
    echo "http://swg-haproxy:80"
  elif docker ps --format '{{.Names}}' | grep -q "${PROJECT}-envoy-1"; then
    echo "http://swg-envoy:80"
  else
    echo "http://swg-haproxy:80"
  fi
}

ensure_jwt_keys() {
  if [[ ! -f config/jwt/private.pem ]]; then
    cp config/jwt/private.pem.example config/jwt/private.pem
    cp config/jwt/public.pem.example config/jwt/public.pem
  fi
}

case "$ACTION" in
  up|start)
    ensure_jwt_keys
    PROXY="${PILOT_CLIENT_PROXY:-$(detect_proxy)}"
    echo "Starting pilot client (proxy=${PROXY})"
    PILOT_CLIENT_PROXY="$PROXY" compose --profile client up -d --build pilot-client
    echo "OK: swg-pilot-client is up."
    echo "  Browser: $0 desktop  →  http://127.0.0.1:6080/vnc.html?autoconnect=1"
    echo "  CLI:     $0 shell | $0 test"
    ;;
  down|stop)
    compose --profile client stop pilot-client 2>/dev/null || true
    compose --profile client rm -f pilot-client 2>/dev/null || true
    ;;
  restart)
    "$0" down
    "$0" up
    ;;
  shell|bash)
    exec docker exec -it swg-pilot-client bash
    ;;
  test)
    exec docker exec swg-pilot-client pilot-client-test "$@"
    ;;
  desktop|vnc|browser)
    if ! docker ps --format '{{.Names}}' | grep -qx swg-pilot-client; then
      echo "Starting pilot client first..." >&2
      "$0" up
    fi
    docker exec -d swg-pilot-client /opt/swg-client/start-desktop.sh
    sleep 2
    echo "Firefox + PAC desktop started."
    echo "  Open: http://127.0.0.1:6080/vnc.html?autoconnect=1&resize=scale"
    echo "  PAC routes external sites via SWG gateway; pilot CA is trusted."
    ;;
  logs)
    docker logs -f swg-pilot-client
    ;;
  exec)
    exec docker exec -it swg-pilot-client "$@"
    ;;
  status)
    docker ps --filter name=swg-pilot-client --format 'table {{.Names}}\t{{.Status}}\t{{.Networks}}'
    ;;
  help|*)
    cat <<EOF
Usage: $0 <command>

  up       Build and start swg-pilot-client on swg-network
  down     Stop and remove the client container
  shell    Interactive bash inside the client
  test     Run proxy + HTTPS smoke tests through the gateway
  desktop  Start Firefox + PAC + noVNC (http://127.0.0.1:6080/vnc.html)
  exec     Run a command inside the client (e.g. curl through proxy)
  status   Show client container state
  logs     Follow client container logs

Environment:
  PILOT_CLIENT_PROXY   Override gateway (default: swg-haproxy:80 or swg-envoy:80)

Examples:
  $0 up
  $0 test
  $0 exec curl -x "\$HTTP_PROXY" -H "Host: example.com" "\$HTTP_PROXY/"
EOF
    ;;
esac
