#!/usr/bin/env bash
# Lab: stash a Goblin connect URL for WIN11 agent rbi_launch proof.
set -euo pipefail
DEVICE_ID="${1:-}"
CLIENT_IP="${2:-192.168.122.21}"
PASS="$(grep -E '^REDIS_PASSWORD=' /home/swg/swg-project/.env 2>/dev/null | head -1 | cut -d= -f2- | tr -d '"' || true)"
AUTH=()
[[ -n "$PASS" ]] && AUTH=(-a "$PASS")
# Mint a real connect URL via classify probe
URL="$(
  ./scripts/appliance/probe-saas-rbi-classify.sh chatgpt.com 2>/dev/null \
    | python3 -c 'import sys,re; t=sys.stdin.read(); m=re.search(r"\"redirect_url\"\s*:\s*\"([^\"]+)\"", t); print(m.group(1) if m else "")'
)"
if [[ -z "$URL" ]]; then
  echo "FAIL: no redirect_url" >&2
  exit 1
fi
ID="$(python3 -c 'import uuid; print(uuid.uuid4().hex[:16])')"
PAYLOAD="$(python3 -c 'import json,sys; print(json.dumps({"id":sys.argv[1],"url":sys.argv[2],"dest_host":"chatgpt.com"},separators=(",",":")))' "$ID" "$URL")"
docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" --no-auth-warning SETEX "swg:rbi:pending:ip:${CLIENT_IP}" 300 "$PAYLOAD"
if [[ -n "$DEVICE_ID" ]]; then
  docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" --no-auth-warning SETEX "swg:rbi:pending:device:${DEVICE_ID}" 300 "$PAYLOAD"
fi
echo "SEEDED id=$ID ip=$CLIENT_IP device=${DEVICE_ID:-none}"
echo "URL_PREFIX=${URL:0:80}"
