#!/usr/bin/env bash
# Pilot Connector CLI — enroll, heartbeat, status, CA install, PAC fetch
# Prefers Go binary at bin/pilot-connect when present (Sprint 3).
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
GO_BIN="${PILOT_CONNECT_BIN:-$ROOT/bin/pilot-connect}"
if [[ -x "$GO_BIN" ]]; then
  export PILOT_REPO_ROOT="$ROOT"
  exec "$GO_BIN" "$@"
fi

STATE_DIR="${PILOT_STATE_DIR:-$HOME/.config/ai-swg-pilot}"
STATE_FILE="$STATE_DIR/state.json"
DEFAULT_PAC="${ROOT}/config/pilot-proxy.pac"
DEFAULT_CA="${ROOT}/certs/ca.crt"

mkdir -p "$STATE_DIR"
chmod 700 "$STATE_DIR"

usage() {
  cat <<'EOF'
Usage: pilot-connect <command> [options]

Commands:
  enroll      --code CODE --server URL     Register device with enrollment code
  heartbeat                              Send heartbeat (requires prior enroll)
  status                                 Show device_id, server URL, last heartbeat
  install-ca  [--ca PATH] [--system]     Import pilot CA (Linux)
  fetch-pac   [--server URL] [--token JWT] [--out FILE]
                                         Download PAC from admin API or local export
  tray                                   Windows system tray agent (status + heartbeat)

Environment:
  PILOT_STATE_DIR   State directory (default: ~/.config/ai-swg-pilot)
  PILOT_ADMIN_TOKEN Bearer JWT for fetch-pac (alternative to --token)
EOF
}

save_state() {
  python3 - "$STATE_FILE" "$@" <<'PY'
import json, sys
path, key, val = sys.argv[1], sys.argv[2], sys.argv[3]
data = {}
try:
    with open(path) as f:
        data = json.load(f)
except FileNotFoundError:
    pass
data[key] = val
with open(path, "w") as f:
    json.dump(data, f, indent=2)
PY
}

load_field() {
  python3 - "$STATE_FILE" "$1" <<'PY'
import json, sys
try:
    print(json.load(open(sys.argv[1])).get(sys.argv[2], ""))
except FileNotFoundError:
    print("")
PY
}

utc_now() {
  date -u +%Y-%m-%dT%H:%M:%SZ
}

cmd_enroll() {
  CODE="" SERVER=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --code) CODE="$2"; shift 2 ;;
      --server) SERVER="$2"; shift 2 ;;
      *) echo "Unknown arg $1" >&2; exit 1 ;;
    esac
  done
  [[ -n "$CODE" && -n "$SERVER" ]] || { echo "Usage: pilot-connect enroll --code CODE --server URL" >&2; exit 1; }
  SERVER="${SERVER%/}"
  RESP=$(curl -sf -X POST "$SERVER/pilot/enroll" -H 'Content-Type: application/json' \
    -d "{\"code\":\"$CODE\",\"hostname\":\"$(hostname)\",\"os\":\"$(uname -s)\"}")
  DEVICE_ID=$(echo "$RESP" | python3 -c "import sys,json; print(json.load(sys.stdin)['device_id'])")
  TOKEN=$(echo "$RESP" | python3 -c "import sys,json; print(json.load(sys.stdin)['device_token'])")
  save_state device_id "$DEVICE_ID"
  save_state device_token "$TOKEN"
  save_state server "$SERVER"
  save_state last_heartbeat "$(utc_now)"
  echo "Enrolled device_id=$DEVICE_ID"
}

cmd_heartbeat() {
  SERVER=$(load_field server)
  TOKEN=$(load_field device_token)
  [[ -n "$SERVER" && -n "$TOKEN" ]] || { echo "Not enrolled" >&2; exit 1; }
  HTTP_CODE=$(curl -sS -o /tmp/pilot-heartbeat-body.$$ -w '%{http_code}' -X POST "$SERVER/pilot/heartbeat" \
    -H @"$(amastan_bearer_hdr "$TOKEN")" -H 'Content-Type: application/json' -d '{}') || true
  BODY=$(cat /tmp/pilot-heartbeat-body.$$ 2>/dev/null || true)
  rm -f /tmp/pilot-heartbeat-body.$$
  if [[ "$HTTP_CODE" == "200" ]]; then
    save_state last_heartbeat "$(utc_now)"
    echo "ok"
    return 0
  fi
  if [[ "$HTTP_CODE" == "404" || "$HTTP_CODE" == "401" ]]; then
    python3 - "$STATE_FILE" <<'PY'
import json, sys
path = sys.argv[1]
try:
    data = json.load(open(path))
except FileNotFoundError:
    data = {}
data.pop("device_id", None)
data.pop("device_token", None)
data.pop("last_heartbeat", None)
json.dump(data, open(path, "w"), indent=2)
PY
    echo "ERROR: Device revoked or not found. Generate a new enrollment code and run:" >&2
    echo "  pilot-connect enroll --code <CODE> --server <URL>" >&2
    exit 1
  fi
  echo "ERROR: heartbeat HTTP $HTTP_CODE: $BODY" >&2
  exit 1
}

cmd_status() {
  python3 - "$STATE_FILE" <<'PY'
import json, sys
path = sys.argv[1]
try:
    data = json.load(open(path))
except FileNotFoundError:
    data = {}
for key in ("device_id", "server", "last_heartbeat"):
    val = data.get(key) or "—"
    print(f"{key}: {val}")
if not any(data.get(k) for k in ("device_id", "server", "last_heartbeat")):
    print("(not enrolled)")
PY
}

cmd_install_ca() {
  CA_PATH="$DEFAULT_CA"
  SYSTEM=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --ca) CA_PATH="$2"; shift 2 ;;
      --system) SYSTEM=1; shift ;;
      *) echo "Unknown arg $1" >&2; exit 1 ;;
    esac
  done
  if [[ ! -f "$CA_PATH" ]]; then
    echo "ERROR: CA not found at $CA_PATH (start stack or pass --ca PATH)" >&2
    exit 1
  fi
  echo "==> Installing pilot CA from $CA_PATH"
  installed=0

  if command -v update-ca-certificates >/dev/null 2>&1; then
    user_cert_dir="$HOME/.local/share/ca-certificates"
    mkdir -p "$user_cert_dir"
    cp "$CA_PATH" "$user_cert_dir/ai-swg-pilot-ca.crt"
    echo "OK: user copy → $user_cert_dir/ai-swg-pilot-ca.crt"
    if [[ "$SYSTEM" -eq 1 ]] && command -v sudo >/dev/null 2>&1; then
      if sudo cp "$CA_PATH" /usr/local/share/ca-certificates/ai-swg-pilot.crt \
        && sudo update-ca-certificates; then
        echo "OK: system trust store updated via update-ca-certificates"
        installed=1
      fi
    elif [[ "$SYSTEM" -eq 1 ]]; then
      echo "NOTE: --system requires sudo; run:" >&2
      echo "  sudo cp $CA_PATH /usr/local/share/ca-certificates/ai-swg-pilot.crt && sudo update-ca-certificates" >&2
    fi
  fi

  if command -v certutil >/dev/null 2>&1; then
    nss_db="${HOME}/.pki/nssdb"
    if [[ -d "$nss_db" ]]; then
      # W4-CA transition: NSS nickname is the cert CN when it is Pilot or Amastan Appliance.
      nss_nick="$(openssl x509 -in "$CA_PATH" -noout -subject -nameopt RFC2253 2>/dev/null \
        | sed -n 's/.*CN=\([^,]*\).*/\1/p')"
      case "$nss_nick" in
        "AI-SWG Pilot CA"|"Amastan Appliance CA") ;;
        *) nss_nick="AI-SWG Pilot CA" ;;
      esac
      if certutil -d "sql:$nss_db" -A -t "C,," -n "$nss_nick" -i "$CA_PATH" 2>/dev/null; then
        echo "OK: NSS DB (Firefox/Chromium) — certutil import ($nss_nick)"
        installed=1
      fi
    else
      echo "NOTE: NSS DB not found at $nss_db — Firefox may need manual import"
    fi
  fi

  if command -v trust >/dev/null 2>&1 && trust anchor "$CA_PATH" 2>/dev/null; then
    echo "OK: p11-kit trust anchor registered"
    installed=1
  fi

  if [[ "$installed" -eq 0 ]]; then
    echo "NOTE: manual import required — see docsV2/PILOT_CONNECTOR.md"
    exit 1
  fi
}

cmd_fetch_pac() {
  SERVER="" TOKEN="" OUT=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --server) SERVER="$2"; shift 2 ;;
      --token) TOKEN="$2"; shift 2 ;;
      --out) OUT="$2"; shift 2 ;;
      *) echo "Unknown arg $1" >&2; exit 1 ;;
    esac
  done
  if [[ -z "$SERVER" ]]; then
    SERVER=$(load_field server)
  fi
  TOKEN="${TOKEN:-${PILOT_ADMIN_TOKEN:-}}"
  OUT="${OUT:-$STATE_DIR/proxy.pac}"

  python3 - "$SERVER" "$TOKEN" "$OUT" "$DEFAULT_PAC" <<'PY'
import json, os, sys, urllib.error, urllib.request

server, token, out_path, fallback = sys.argv[1:5]
profile = None

if server:
    server = server.rstrip("/")
    url = f"{server}/admin/network/client-gateway"
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=15) as resp:
            profile = json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        print(f"WARN: client-gateway API HTTP {exc.code} — falling back to local PAC", file=sys.stderr)
    except Exception as exc:
        print(f"WARN: client-gateway fetch failed ({exc}) — falling back", file=sys.stderr)

if profile:
    host = str(profile.get("gateway_host", "127.0.0.1")).strip()
    http_port = int(profile.get("http_port") or 80)
    https_port = int(profile.get("https_port") or 443)
    bypass = [str(x).strip() for x in (profile.get("bypass_list") or []) if str(x).strip()]
    upstream_host = (profile.get("upstream_parent_proxy_host") or "").strip()
    upstream_port = profile.get("upstream_parent_proxy_port")

    edge = f"PROXY {host}:{http_port}"
    edge_https = f"PROXY {host}:{https_port}"
    if upstream_host and upstream_port:
        parent = f"PROXY {upstream_host}:{upstream_port}"
        proxy_chain = f"{edge}; {parent}; {edge_https}; {parent}"
    else:
        proxy_chain = f"{edge}; {edge_https}"

    bypass_checks = []
    for entry in bypass:
        if entry.startswith("*."):
            suffix = entry[2:].replace('"', '\\"')
            bypass_checks.append(f'      shExpMatch(host, "*.{suffix}")')
        else:
            safe = entry.replace('"', '\\"')
            bypass_checks.append(f'      shExpMatch(host, "{safe}")')
    if bypass_checks:
        bypass_block = "  if (isPlainHostName(host) ||\n" + " ||\n".join(bypass_checks) + ") {\n    return \"DIRECT\";\n  }"
    else:
        bypass_block = '  if (isPlainHostName(host)) {\n    return "DIRECT";\n  }'

    pac = f"""// AI-SWG client gateway PAC — fetched from {url}
function FindProxyForURL(url, host) {{
{bypass_block}
  return "{proxy_chain}";
}}
"""
else:
    if not os.path.isfile(fallback):
        print(f"ERROR: no API profile and missing fallback {fallback}", file=sys.stderr)
        sys.exit(1)
    with open(fallback, encoding="utf-8") as f:
        pac = f.read()
    print(f"Using fallback PAC: {fallback}", file=sys.stderr)

os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
with open(out_path, "w", encoding="utf-8") as f:
    f.write(pac)
print(out_path)
PY
}

cmd="${1:-}"
shift || true

case "$cmd" in
  ""|-h|--help|help) usage ;;
  enroll) cmd_enroll "$@" ;;
  heartbeat) cmd_heartbeat ;;
  status) cmd_status ;;
  install-ca) cmd_install_ca "$@" ;;
  fetch-pac) cmd_fetch_pac "$@" ;;
  *)
    echo "Unknown command: $cmd" >&2
    usage >&2
    exit 1
    ;;
esac
