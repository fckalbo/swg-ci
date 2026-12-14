#!/usr/bin/env bash
set -euo pipefail
# Hit pomerium container IP:443 from inside docker network (bypass host Envoy if present)
CID="$(docker ps --format '{{.Names}}' | grep pomerium | head -1)"
IP="$(docker inspect -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$CID")"
echo "pomerium_ip=$IP"
curl -sk -D - -o /dev/null --max-redirs 0 --resolve "192.168.122.79:443:${IP}" "https://192.168.122.79/" | head -20
echo '---'
# compare host :8445
curl -sk -D - -o /dev/null --max-redirs 0 "https://192.168.122.79:8445/" | head -20
# who publishes 8445?
docker ps --format '{{.Names}} {{.Ports}}' | grep 8445 || true
ss -lntp 2>/dev/null | grep 8445 || true
