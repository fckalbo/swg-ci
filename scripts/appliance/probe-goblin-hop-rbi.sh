#!/usr/bin/env bash
# SWG-RBI-01: Goblin hop create → ticket → destroy (skip only when RBI deliberately unset).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

if [[ -f "$ROOT/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$ROOT/.env"
  set +a
fi

run_probe() {
  local py_path="$1"
  python3 <<PY
import asyncio
import sys

sys.path.insert(0, "${py_path}")
from app.rbi import engine as rbi_engine

async def main() -> int:
    client = rbi_engine.hop_client()
    if client is None:
        print("SWG-RBI-01 FAIL: hop configured but client init failed (token/url)")
        return 1
    if not await client.available():
        print("SWG-RBI-01 FAIL: hop configured but unreachable")
        return 1
    session = await client.create("https://example.com/", "firefox", "qa_rbi_probe", ttl_minutes=5)
    sid = session.id
    ticket = await client.ticket(sid)
    if "t=" not in (ticket.connect_url or ""):
        print("SWG-RBI-01 FAIL: ticket URL missing t=")
        await client.destroy(sid)
        return 1
    ok = await client.destroy(sid)
    if not ok:
        print("SWG-RBI-01 FAIL: destroy returned false")
        return 1
    print("SWG-RBI-01 PASS: create ticket destroy")
    return 0

raise SystemExit(asyncio.run(main()))
PY
}

_hop_url="${GOBLIN_HOP_URL:-}"
_token_file="${GOBLIN_HOP_TOKEN_FILE:-/config/goblin/hop-token}"
_host_token=""
if [[ "$_token_file" == /config/goblin/* ]]; then
  _host_token="$ROOT/${_token_file#/}"
else
  _host_token="$_token_file"
fi

_intentionally_off=1
[[ -n "$_hop_url" ]] && _intentionally_off=0
[[ -f "$_host_token" ]] && _intentionally_off=0

if (( _intentionally_off )); then
  echo "SWG-RBI-01 SKIP: Goblin hop not configured"
  exit 2
fi

_TARGET=""
if command -v docker >/dev/null 2>&1; then
  for svc in sidecar sidecar-a sidecar-b sidecar-c sidecar-d; do
    cid="$(docker compose -f "$ROOT/docker-compose.yml" -f "$ROOT/docker-compose.lab-appliance.yml" ps -q "$svc" 2>/dev/null | head -1 || true)"
    if [[ -n "$cid" ]]; then
      _TARGET="$cid"
      break
    fi
  done
fi

if [[ -n "$_TARGET" ]]; then
  docker exec -i "$_TARGET" bash -c 'python3 <<'"'"'PY'"'"'
import asyncio
import sys
sys.path.insert(0, "/app")
from app.rbi import engine as rbi_engine

async def main() -> int:
    client = rbi_engine.hop_client()
    if client is None:
        print("SWG-RBI-01 FAIL: hop configured but client init failed (token/url)")
        return 1
    if not await client.available():
        print("SWG-RBI-01 FAIL: hop configured but unreachable")
        return 1
    session = await client.create("https://example.com/", "firefox", "qa_rbi_probe", ttl_minutes=5)
    sid = session.id
    ticket = await client.ticket(sid)
    if "t=" not in (ticket.connect_url or ""):
        print("SWG-RBI-01 FAIL: ticket URL missing t=")
        await client.destroy(sid)
        return 1
    ok = await client.destroy(sid)
    if not ok:
        print("SWG-RBI-01 FAIL: destroy returned false")
        return 1
    print("SWG-RBI-01 PASS: create ticket destroy")
    return 0

raise SystemExit(asyncio.run(main()))
PY'
  exit $?
fi

export GOBLIN_HOP_URL="${GOBLIN_HOP_URL:-https://goblin-control:8443}"
if [[ -f "$_host_token" ]]; then
  export GOBLIN_HOP_TOKEN_FILE="$_host_token"
fi
run_probe "$ROOT/sidecar"