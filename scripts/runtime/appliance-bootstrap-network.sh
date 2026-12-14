#!/usr/bin/env bash
# Phase 2 appliance network bootstrap: mgmt DHCP → link-local fallback; data NIC untouched.
# Skips when network state is CONFIGURED. Sets state BOOTSTRAP on success.
set -euo pipefail

STATE_DIR="/var/lib/ai-swg/network"
STATE_FILE="${STATE_DIR}/state"
MARKER="/var/lib/ai-swg/bootstrap-network.done"
NETPLAN_DST="/etc/netplan/99-ai-swg-bootstrap.yaml"
ROOT="${SWG_PROJECT_ROOT:-/home/swg/swg-project}"
TEMPLATE="${ROOT}/config/netplan/99-ai-swg-bootstrap-mgmt-dhcp.yaml.template"
LINK_LOCAL_ADDR="169.254.10.10/16"
DHCP_WAIT_SEC="${SWG_BOOTSTRAP_DHCP_WAIT:-15}"

log() { echo "[appliance-bootstrap-network] $*"; }

if [[ "${EUID:-0}" -ne 0 ]]; then
  echo "Run as root" >&2
  exit 1
fi

mkdir -p "$STATE_DIR" /var/lib/ai-swg

if [[ -f "$STATE_FILE" ]]; then
  current="$(tr -d '[:space:]' <"$STATE_FILE" | tr '[:lower:]' '[:upper:]')"
  if [[ "$current" == "CONFIGURED" || "$current" == "LOCKED" ]]; then
    if [[ -f /etc/netplan/99-ai-swg-appliance.yaml ]] || [[ -f /etc/netplan/99-ai-swg-appliance.yml ]]; then
      log "network already ${current} with production netplan — skipping bootstrap"
      exit 0
    fi
    log "state ${current} but production netplan missing (e.g. fresh clone) — resetting to FACTORY"
    echo "FACTORY" >"$STATE_FILE"
    current="FACTORY"
  fi
fi

if [[ -f "$MARKER" ]]; then
  log "bootstrap already completed ($(cat "$MARKER"))"
  exit 0
fi

# ZTP stub: if cloud-init or guestinfo already applied production netplan, defer to host-agent.
if [[ -f /var/lib/cloud/instance/cloud-config.txt ]] && grep -qE 'network:|addresses:' /var/lib/cloud/instance/cloud-config.txt 2>/dev/null; then
  log "cloud-init network metadata detected — skipping bootstrap (ZTP path)"
  echo "BOOTSTRAP" >"$STATE_FILE"
  date -Iseconds >"$MARKER"
  exit 0
fi

mapfile -t NICS < <(
  ip -o link show \
    | awk -F': ' '{print $2}' \
    | grep -E '^(en|eth|ens)' \
    | grep -v '@' \
    | sort
)

if [[ "${#NICS[@]}" -eq 0 ]]; then
  log "WARN: no ethernet NICs — setting FACTORY state"
  echo "FACTORY" >"$STATE_FILE"
  exit 0
fi

PRIMARY="${NICS[0]}"
log "mgmt bootstrap on ${PRIMARY} (data NICs not configured)"

for f in /etc/netplan/99-ai-swg-appliance.yaml /etc/netplan/99-ai-swg-appliance.yml; do
  [[ -f "$f" ]] || continue
  log "disabling production static netplan: $f"
  mv "$f" "${f}.bak.$(date +%s)"
done
for f in /etc/netplan/*.yaml /etc/netplan/*.yml; do
  [[ -f "$f" ]] || continue
  case "$f" in
    /etc/netplan/50-cloud-init.yaml|/etc/netplan/50-cloud-init.yml) continue ;;
    /etc/netplan/99-ai-swg-bootstrap.yaml|/etc/netplan/99-ai-swg-bootstrap.yml) continue ;;
  esac
  if grep -qE '192\.168\.122\.|192\.168\.123\.' "$f" 2>/dev/null; then
    log "disabling lab static netplan: $f"
    mv "$f" "${f}.bak.$(date +%s)"
  fi
done

sed -e "s/__PRIMARY_NIC__/${PRIMARY}/" "$TEMPLATE" >"$NETPLAN_DST"
chmod 0600 "$NETPLAN_DST"

log "applying mgmt bootstrap netplan"
if systemctl is-active --quiet NetworkManager 2>/dev/null; then
  log "stopping NetworkManager (bootstrap uses systemd-networkd)"
  systemctl stop NetworkManager 2>/dev/null || true
fi
systemctl enable systemd-networkd 2>/dev/null || true
systemctl start systemd-networkd 2>/dev/null || true
netplan generate
if [[ -t 0 ]]; then
  netplan try --timeout 30 || netplan apply
else
  # Non-interactive boot: never fail the oneshot if DHCP is slow (link-local fallback below).
  netplan apply || log "WARN: netplan apply exited $?"
fi
systemctl restart systemd-networkd 2>/dev/null || true
ip link set "$PRIMARY" up 2>/dev/null || true

got_ip=""
for ((i = 1; i <= DHCP_WAIT_SEC; i++)); do
  if ip -4 -o addr show dev "$PRIMARY" | grep -qv '169\.254\.'; then
    got_ip="$(ip -4 -o addr show dev "$PRIMARY" | awk '{print $4}' | head -1)"
    break
  fi
  sleep 1
done

if [[ -z "$got_ip" ]]; then
  log "DHCP timeout — adding link-local fallback ${LINK_LOCAL_ADDR} on ${PRIMARY}"
  ip addr add "$LINK_LOCAL_ADDR" dev "$PRIMARY" 2>/dev/null || true
fi

echo "BOOTSTRAP" >"$STATE_FILE"
{
  echo "bootstrapped_at=$(date -Iseconds)"
  echo "primary=${PRIMARY}"
  echo "link_local_fallback=$([[ -z "$got_ip" ]] && echo yes || echo no)"
} >"$MARKER"

log "bootstrap complete — complete setup via Admin UI (static mgmt + data)"
