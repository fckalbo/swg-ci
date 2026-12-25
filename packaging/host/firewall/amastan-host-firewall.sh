#!/usr/bin/env bash
# Amastan host firewall: default-deny inbound per interface (F-004).
#
# Owns two iptables chains and nothing else:
#   AMASTAN-IN   jumped from INPUT (policy DROP)
#   AMASTAN-FWD  jumped from DOCKER-USER, after Goblin's jumps, before Docker's final RETURN
# plus AMASTAN-IN in ip6tables (default-drop mirror; the product is IPv4-only).
# Chains we do not own (INPUT rules of others, FORWARD, DOCKER*, GOBLIN-*) are never flushed.
#
# Two layers, loaded together in one iptables-restore:
#   baseline  needs no address and no interface: INPUT policy DROP (loopback, established,
#             ICMP, DHCP before Setup) and, in AMASTAN-FWD, every Docker-published port
#             dropped (conntrack state DNAT). Loaded before Docker restores any container.
#   planes    per plane (management, data): the allows for that address on the NIC that owns
#             it. A plane whose address is not set, not on exactly one interface, or on a NIC
#             without link stays closed ("waiting"); the other plane still loads.
# Addresses come from the runtime env Setup writes (SWG_MGMT_IP, SWG_DATA_IP, ADMIN_UI_SCHEME);
# the interface of each from `ip -o addr show to <ip>`. No address is hard-coded.
#
# Usage:
#   amastan-host-firewall.sh render  [--ipv6] [--boot]     print the iptables-restore input
#   amastan-host-firewall.sh apply   [--boot] [--dry-run] [--wait SECONDS] [--keep-mgmt-open]
#                                                         test, then load; idempotent
#   amastan-host-firewall.sh refresh                      apply again if a plane's address,
#                                                         interface or link changed, or if the
#                                                         live rules drifted (repair; timer)
#   amastan-host-firewall.sh verify  [--baseline]         exit 1 on drift or a waiting plane;
#                                                         --baseline: only the baseline is live
#   amastan-host-firewall.sh ports   [--scheme http|https] the published-port table (tests)
#   amastan-host-firewall.sh render-egress-state           the mgmt-egress.json refresh would write
#   amastan-host-firewall.sh render-egress-routes          the policy routing of the egress bridge
#
# --boot: without addresses and before Setup, load the pre-Setup baseline (adds DHCP replies).
# Exit codes: 0 loaded, every plane open
#             3 loaded, a plane is waiting (closed) - the reason is printed
#             2 loaded the baseline only: the runtime env is invalid (both planes closed)
#             1 nothing changed: the rule set could not be loaded (previous rules kept)
#             4 nothing changed: --keep-mgmt-open and the result would close an open
#               management plane (SSH gate and Admin UI paths must never cut management)
#
# The script writes nothing under /tmp: systemd-tmpfiles-setup empties /tmp at boot while this
# runs (W1-I). State lives in $STATE_DIR (/run/amastan).
#
# Recovery (W1-J): on every apply and every timer refresh with the baseline live, units that
# failed (Docker, which refused without the baseline, the stack, the remote browser's firewall) are
# reset and started ("RECOVER:" in the journal), at most 3 times per boot; after that
# "RECOVER: limit reached" and they stay failed until someone runs the reset-failed it names.
# Restarting Docker (by hand, or a docker-ce package upgrade) restarts the stack too (Requires=):
# a few minutes, and one of its 12 starts per 6 h. If the stack then refuses to start after
# several restarts: systemctl reset-failed amastan-stack.service, then start it.
# Support: if Docker refused to start because the baseline was missing (its ExecStartPre runs
# `verify --baseline`), loading the rules brings it back; by hand that is:
#   amastan-host-firewall.sh apply --boot
#   systemctl reset-failed docker.service docker.socket
#   systemctl start docker.service amastan-stack.service
# Management link down at boot: systemd-networkd-wait-online shows failed after its 30 s timeout: expected and harmless.
#
# W9-1e management egress (docs/design/w9-1-siem-tls.md §12.4, §13.10, §14.8): the bridge
# amastan-mgmt0 (siem-exporter, Keycloak; compose overlay compose/overlays/mgmt-egress.yml) leaves
# only by the management NIC, SNATed to SWG_MGMT_IP, while the egress is open (ready, or degraded
# for under 60 s); otherwise it is dropped. The state is written to $EGRESS_STATE_FILE through
# amastan-egress-state-write (0644 in a 0755 directory, atomic) by apply and refresh.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
EGRESS_BRIDGE=amastan-mgmt0
EGRESS_TABLE=amastan-mgmt
EGRESS_TABLE_ID=201
EGRESS_DEFAULT_SUBNET=172.31.4.0/28
EGRESS_CLOSE_AFTER=60
# Ruling W9-1 GATE-ROOT: the W9-1e test paths (state file, writer, checker, clock) are test-gated
# (appliance-cli/internal/diskencrypt/amastan-test-env-vars.list): honoured only under a valid
# disposable-VM marker, the switch of scripts/productization/amastan-test-env.sh, taken from the
# fixed install root, else from this script's own tree; otherwise the fixed value, and an ignored
# value is named on stderr. Prints the value.  Args: VAR FIXED
fw_test_gated_path() {
  local var=$1 fixed=$2 val=${!1:-} helper
  if [[ -n $val && $val != "$fixed" ]]; then
    for helper in /opt/amastan/scripts/productization/amastan-test-env.sh \
      "$SCRIPT_DIR/../../../scripts/productization/amastan-test-env.sh"; do
      [[ -f $helper ]] || continue
      # shellcheck source=scripts/productization/amastan-test-env.sh
      if (source "$helper" && amastan_test_env_overrides_active); then
        printf '%s' "$val"
        return 0
      fi
      break
    done
    printf 'amastan-host-firewall: %s from the environment ignored (no disposable-VM marker): using %s\n' "$var" "$fixed" >&2
  fi
  printf '%s' "$fixed"
}
EGRESS_STATE_FILE=$(fw_test_gated_path AMASTAN_MGMT_EGRESS_STATE /run/amastan/egress/mgmt-egress.json)
EGRESS_STATE_WRITER=$(fw_test_gated_path AMASTAN_MGMT_EGRESS_STATE_WRITER "$SCRIPT_DIR/amastan-egress-state-write")
EGRESS_CHECKER=$(fw_test_gated_path AMASTAN_MGMT_EGRESS_CHECKER "$SCRIPT_DIR/../../../scripts/integrations/check_mgmt_egress_subnet.py")
# W9-SEC1: the runtime env, setup.done, the state directory, the lab marker (refuse_lab) and the
# systemctl the recovery step runs are test-gated the same way.
RUNTIME_ENV=$(fw_test_gated_path AMASTAN_RUNTIME_ENV /etc/amastan/runtime.env)
SETUP_DONE=$(fw_test_gated_path AMASTAN_SETUP_DONE /etc/amastan/setup.done)
STATE_DIR=$(fw_test_gated_path AMASTAN_HOST_FIREWALL_STATE_DIR /run/amastan)
LAB_MARKER=$(fw_test_gated_path AMASTAN_LAB_MARKER /etc/amastan/lab-appliance)
SYSTEMCTL_FIXED=systemctl
SYSTEMCTL=$(fw_test_gated_path AMASTAN_FW_SYSTEMCTL "$SYSTEMCTL_FIXED")
readonly RUNTIME_ENV SETUP_DONE STATE_DIR LAB_MARKER SYSTEMCTL_FIXED SYSTEMCTL
CHAIN_SNAT=AMASTAN-SNAT

CHAIN_IN=AMASTAN-IN
CHAIN_FWD=AMASTAN-FWD

# Published-port table. Must equal what the product compose publishes on the LAN addresses
# (tests/productization/image/test_host_firewall_rules.sh renders the compose argv and compares).
#   <role> <proto> <port|lo:hi> [https]
PORT_TABLE=(
  "mgmt tcp 8080"
  "mgmt tcp 8443 https"
  "data tcp 80"
  "data tcp 443"
  "data tcp 8010"
  "data tcp 8443"
  "data tcp 4443"
  "data tcp 3478"
  "data udp 3478"
  "data udp 49160:49200"
)
# Ports compose publishes on a LAN address but this firewall deliberately does not allow (the
# baseline DNAT drop closes them). Empty: W1-C moved Prometheus 9090 to loopback on the product
# layouts. The HA lab still publishes it (founder question Q3) but runs none of the image scripts,
# so this table never applies there (apply also refuses on /etc/amastan/lab-appliance).
DENY_TABLE=()
SSH_PORT=22

EXIT_WAITING=3
EXIT_INVALID=2
EXIT_MGMT_GUARD=4
# Our DOCKER-USER jump carries one of two tags, so a misplaced one is removed by its rule
# spec, never by an index another tool (Goblin's -I 1) could shift (W1-D re-review N4).
JUMP_TAGS=(amastan-fwd-1 amastan-fwd-2)

die() { printf 'amastan-host-firewall: %s\n' "$*" >&2; exit 2; }
fail() { printf 'amastan-host-firewall: %s\n' "$*" >&2; exit 1; }
log() { printf 'amastan-host-firewall: %s\n' "$*"; }
warn() { printf 'amastan-host-firewall: %s\n' "$*" >&2; }

usage() {
  sed -n '2,39p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
}

# --- input ---------------------------------------------------------------------------------

env_value() {
  local key=$1 line val
  [[ -r $RUNTIME_ENV ]] || { printf ''; return 0; }
  line=$(grep -E "^${key}=" "$RUNTIME_ENV" | tail -n 1 || true)
  val=${line#*=}
  val=${val%$'\r'}
  if [[ $val == \'*\' || $val == \"*\" ]]; then
    val=${val:1:${#val}-2}
  fi
  printf '%s' "$val"
}

valid_ipv4() {
  local ip=$1 o
  [[ $ip =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  for o in "${BASH_REMATCH[@]:1}"; do
    ((10#$o <= 255)) || return 1
  done
  [[ $ip != 0.0.0.0 && $ip != 127.* && $ip != 255.255.255.255 ]]
}

# Prints the interface holding ip (exit 0), or the reason it has none (exit 1). Both on stdout:
# no scratch file (W1-I).
iface_of() {
  local ip=$1 out n ifc link
  out=$(ip -o -4 addr show to "$ip" 2>/dev/null | awk '{print $2}' | sed 's/@.*//' | sort -u)
  n=$(printf '%s\n' "$out" | sed '/^$/d' | wc -l)
  if [[ $n -eq 0 ]]; then
    printf '%s is on no interface (not configured yet, or its NIC has no link)' "$ip"; return 1
  fi
  if [[ $n -gt 1 ]]; then
    printf '%s is on more than one interface (%s)' "$ip" "$(printf '%s' "$out" | tr '\n' ' ')"; return 1
  fi
  ifc=$out
  link=$(ip -o link show dev "$ifc" 2>/dev/null || true)
  if [[ -z $link || $link == *NO-CARRIER* || $link == *"state DOWN"* ]]; then
    printf '%s is on %s, which has no link' "$ip" "$ifc"; return 1
  fi
  printf '%s' "$ifc"
}

# Sets MODE (planes|presetup|invalid), MGMT, DATA, MGMT_IF, DATA_IF (empty = plane waiting),
# WAIT_MGMT, WAIT_DATA (reasons), INVALID (reason), LINKED (0|1), HTTPS (0|1). Never exits:
# whatever is missing closes its plane, and the baseline always loads.
resolve() {
  local boot=$1 scheme
  MGMT=$(env_value SWG_MGMT_IP)
  DATA=$(env_value SWG_DATA_IP)
  scheme=$(env_value ADMIN_UI_SCHEME)
  HTTPS=0
  [[ $scheme == https ]] && HTTPS=1
  MGMT_IF="" DATA_IF="" LINKED=0 WAIT_MGMT="" WAIT_DATA="" INVALID=""
  if [[ -z $MGMT && -z $DATA && ! -e $SETUP_DONE && $boot -eq 1 ]]; then
    MODE=presetup
    return 0
  fi
  MODE=planes
  if [[ -z $MGMT && -z $DATA ]]; then
    INVALID="SWG_MGMT_IP and SWG_DATA_IP are not set in $RUNTIME_ENV (Setup writes them)"
  elif [[ -n $MGMT && $MGMT == "$DATA" ]]; then
    INVALID="SWG_MGMT_IP and SWG_DATA_IP are the same address ($MGMT): management and data are separate roles"
  fi
  if [[ -n $INVALID ]]; then
    MODE=invalid
    return 0
  fi
  local out
  if [[ -z $MGMT ]]; then
    WAIT_MGMT="SWG_MGMT_IP is not set in $RUNTIME_ENV"
  elif ! valid_ipv4 "$MGMT"; then
    WAIT_MGMT="SWG_MGMT_IP is not a usable IPv4 address: $MGMT"
  elif out=$(iface_of "$MGMT"); then
    MGMT_IF=$out
  else
    WAIT_MGMT="management address $out"
  fi
  if [[ -z $DATA ]]; then
    WAIT_DATA="SWG_DATA_IP is not set in $RUNTIME_ENV"
  elif ! valid_ipv4 "$DATA"; then
    WAIT_DATA="SWG_DATA_IP is not a usable IPv4 address: $DATA"
  elif out=$(iface_of "$DATA"); then
    DATA_IF=$out
  else
    WAIT_DATA="data address $out"
  fi
  if [[ -n $MGMT_IF && -n $DATA_IF && $MGMT_IF == "$DATA_IF" ]]; then
    LINKED=1
  fi
}

# --- management egress (W9-1e) -------------------------------------------------------------

# After resolve: sets EGRESS_JSON (what mgmt-egress.json gets), EGRESS_OPEN (1 = ready or
# degraded: SNAT and the management-NIC-only forward), EGRESS_SRC, EGRESS_IF, EGRESS_GW, and
# EGRESS_REFUSE: the container ranges the bridge never reaches (ruling W9-1 EGRESS-PIN; a listing
# that fails is check_failed, like the overlap check).
# The check: an operator close (no management plane, setup not done) is not_ready at once;
# a transient failure (NIC, address, route, overlap, check error) after ready is degraded for
# EGRESS_CLOSE_AFTER seconds (SNAT kept), then not_ready; with no ready before, not_ready.
egress_resolve() {
  local reason="" closed=0 out rc=0 now lans subnet
  EGRESS_REFUSE=""
  now=$(fw_test_gated_path AMASTAN_HOST_FIREWALL_NOW "$(date +%s)")
  subnet=$(env_value SWG_MGMT_EGRESS_SUBNET)
  EGRESS_SUBNET=${subnet:-$EGRESS_DEFAULT_SUBNET}
  EGRESS_GW=""
  if [[ $MODE != planes || -z $MGMT || ! -e $SETUP_DONE ]]; then
    reason=management_plane_closed
    closed=1
  elif [[ -z $MGMT_IF ]]; then
    if [[ $WAIT_MGMT == *"no link"* ]]; then reason=mgmt_nic_down; else reason=mgmt_address_missing; fi
  else
    EGRESS_GW=$(ip -4 route show default dev "$MGMT_IF" 2>/dev/null | awk '$1 == "default" && $2 == "via" {print $3; exit}' || true)
    if [[ -z $EGRESS_GW ]]; then
      reason=mgmt_route_missing
    else
      lans=$(env_value SWG_CUSTOMER_LANS)
      out=$(python3 "$EGRESS_CHECKER" --live --skip-pools --first --subnet "$EGRESS_SUBNET" --customer-lans "$lans" 2>/dev/null) || rc=$?
      case $rc in
        0) ;;
        1) reason="subnet_collision:${out}" ;;
        *) reason=check_failed ;;
      esac
      if [[ -z $reason ]]; then
        EGRESS_REFUSE=$(python3 "$EGRESS_CHECKER" --container-ranges --subnet "$EGRESS_SUBNET" 2>/dev/null) || reason=check_failed
        # Every line one IPv4 CIDR, at least one: anything else is not a list the rules can use.
        if [[ -z $reason ]] && { [[ -z $EGRESS_REFUSE ]] ||
          grep -vqxE '([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}' <<<"$EGRESS_REFUSE"; }; then
          reason=check_failed
        fi
      fi
    fi
  fi
  local result
  result=$(python3 -I - "$EGRESS_STATE_FILE" "$now" "${MGMT:-}" "${MGMT_IF:-}" "$EGRESS_SUBNET" "$reason" "$closed" "$EGRESS_CLOSE_AFTER" <<'PY'
import json, sys

path, now, src, iface, subnet, reason, closed, close_after = sys.argv[1:9]
now, close_after = int(now), int(close_after)
try:
    with open(path, encoding="utf-8") as fh:
        prior = json.load(fh)
except (OSError, ValueError, UnicodeDecodeError):
    prior = None
if not isinstance(prior, dict):
    prior = {}
st = prior.get("state")
since = prior.get("not_ready_since")
valid = isinstance(since, int) and not isinstance(since, bool) and 0 <= now - since
out = {"state": "ready", "src": src or None, "iface": iface or None, "subnet": subnet, "reason": None}
if reason:
    out["reason"] = reason
    if closed != "1" and st == "ready":
        out.update(state="degraded", not_ready_since=now, src=prior.get("src") or out["src"], iface=prior.get("iface") or out["iface"])
    elif closed != "1" and st == "degraded" and valid and now - since < close_after:
        out.update(state="degraded", not_ready_since=since, src=prior.get("src") or out["src"], iface=prior.get("iface") or out["iface"])
    else:
        out.update(state="not_ready", not_ready_since=since if (valid and st in ("degraded", "not_ready")) else now)
print(json.dumps(out, sort_keys=True))
print("\t".join([out["state"], out["src"] or "-", out["iface"] or "-"]))
PY
  ) || fail "egress: could not compute the egress state"
  EGRESS_JSON=$(sed -n 1p <<<"$result")
  local state
  IFS=$'\t' read -r state EGRESS_SRC EGRESS_IF <<<"$(sed -n 2p <<<"$result")"
  EGRESS_OPEN=0
  if [[ ($state == ready || $state == degraded) && $EGRESS_SRC != - && $EGRESS_IF != - ]]; then
    EGRESS_OPEN=1
  fi
}

# Publishes EGRESS_JSON through the one writer (atomic, 0644). A failure fails the command.
egress_publish() {
  printf '%s\n' "$EGRESS_JSON" | "$EGRESS_STATE_WRITER" "$EGRESS_STATE_FILE" \
    || fail "egress: could not write $EGRESS_STATE_FILE (amastan-egress-state-write)"
}

# Policy routing of the egress bridge: by the management NIC's gateway, in its own table.
render_egress_routes() {
  [[ $EGRESS_OPEN -eq 1 && -n $EGRESS_GW ]] || return 0
  printf 'ip rule add iif %s lookup %s\n' "$EGRESS_BRIDGE" "$EGRESS_TABLE"
  printf 'ip route replace default via %s dev %s table %s\n' "$EGRESS_GW" "$EGRESS_IF" "$EGRESS_TABLE"
}

load_egress_routes() {
  local tables=/etc/iproute2/rt_tables.d/amastan-mgmt.conf
  while ip rule del iif "$EGRESS_BRIDGE" lookup "$EGRESS_TABLE" 2>/dev/null; do :; done
  [[ $EGRESS_OPEN -eq 1 && -n $EGRESS_GW ]] || return 0
  if ! grep -qs "^$EGRESS_TABLE_ID $EGRESS_TABLE\$" "$tables"; then
    mkdir -p "$(dirname "$tables")"
    printf '%s %s\n' "$EGRESS_TABLE_ID" "$EGRESS_TABLE" >"$tables"
  fi
  ip rule add iif "$EGRESS_BRIDGE" lookup "$EGRESS_TABLE" || fail "egress: ip rule add failed"
  ip route replace default via "$EGRESS_GW" dev "$EGRESS_IF" table "$EGRESS_TABLE" || fail "egress: ip route replace failed"
}

ensure_snat_jump() {
  iptables -t nat -C POSTROUTING -j "$CHAIN_SNAT" 2>/dev/null || iptables -t nat -I POSTROUTING 1 -j "$CHAIN_SNAT"
}

waiting_lines() {
  [[ -z $INVALID ]] || printf 'invalid=%s\n' "$INVALID"
  [[ -z $WAIT_MGMT ]] || printf 'waiting=mgmt %s\n' "$WAIT_MGMT"
  [[ -z $WAIT_DATA ]] || printf 'waiting=data %s\n' "$WAIT_DATA"
  return 0
}

result_code() {
  if [[ -n $INVALID ]]; then return $EXIT_INVALID; fi
  if [[ -n $WAIT_MGMT || -n $WAIT_DATA ]]; then return $EXIT_WAITING; fi
  return 0
}

report_waiting() {
  [[ -z $INVALID ]] || warn "INVALID: $INVALID: both planes stay closed (baseline only)"
  [[ -z $WAIT_MGMT ]] || warn "WAITING: management plane closed: $WAIT_MGMT"
  [[ -z $WAIT_DATA ]] || warn "WAITING: data plane closed: $WAIT_DATA"
  return 0
}

# --- rule sets -----------------------------------------------------------------------------

# Rows of PORT_TABLE that apply: "<role> <proto> <port>".
active_ports() {
  local row role proto port flag
  for row in "${PORT_TABLE[@]}"; do
    read -r role proto port flag <<<"$row"
    if [[ ${flag:-} == https && $HTTPS -ne 1 ]]; then
      continue
    fi
    printf '%s %s %s\n' "$role" "$proto" "$port"
  done
}

render_v4() {
  printf '*filter\n'
  # Built-in policy in the same transaction (--noflush keeps INPUT's rules): W1-D re-review N2.
  printf ':INPUT DROP [0:0]\n'
  printf ':%s - [0:0]\n' "$CHAIN_IN" "$CHAIN_FWD"
  # --- baseline: no address, no interface ---
  printf -- '-A %s -i lo -j ACCEPT\n' "$CHAIN_IN"
  printf -- '-A %s -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n' "$CHAIN_IN"
  printf -- '-A %s -m conntrack --ctstate INVALID -j DROP\n' "$CHAIN_IN"
  # Ruling W9-1 EGRESS-PIN: the egress bridge never reaches the box itself (its management, data
  # and Docker gateway addresses are delivered locally: INPUT, never FORWARD).
  printf -- '-A %s -i %s -j DROP\n' "$CHAIN_IN" "$EGRESS_BRIDGE"
  if [[ -n $MGMT_IF && -n $DATA_IF && $LINKED -eq 0 ]]; then
    # Weak-host path: a data-side PC routing to the management address via the data NIC.
    printf -- '-A %s -i %s -d %s/32 -j DROP\n' "$CHAIN_IN" "$DATA_IF" "$MGMT"
  fi
  printf -- '-A %s -p icmp -m icmp --icmp-type 8 -m limit --limit 10/sec --limit-burst 20 -j ACCEPT\n' "$CHAIN_IN"
  local t
  for t in 3 11 12; do
    printf -- '-A %s -p icmp -m icmp --icmp-type %s -j ACCEPT\n' "$CHAIN_IN" "$t"
  done
  if [[ $MODE == presetup ]]; then
    # DHCP client replies while the interface is still DHCP (Setup sets static addresses).
    printf -- '-A %s -p udp -m udp --sport 67 --dport 68 -j ACCEPT\n' "$CHAIN_IN"
  fi
  if [[ -n $MGMT_IF ]]; then
    # Breakglass SSH: management address only (sshd stays masked unless a support window opens it).
    printf -- '-A %s -d %s/32 -i %s -p tcp -m tcp --dport %s -j ACCEPT\n' "$CHAIN_IN" "$MGMT" "$MGMT_IF" "$SSH_PORT"
  fi

  # DOCKER-USER: Docker-published ports, matched on the pre-DNAT destination.
  # RETURN hands an allowed packet back to Docker's own chains; we only ever restrict.
  printf -- '-A %s -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n' "$CHAIN_FWD"
  # W9-1e: the egress bridge. Open: only by the management NIC (SNAT below). Closed (and in the
  # baseline): dropped, so nothing on it leaves before the SNAT is installed.
  if [[ ${EGRESS_OPEN:-0} -eq 1 ]]; then
    # Ruling W9-1 EGRESS-PIN: never loopback, link-local (169.254.169.254 included), the box's own
    # addresses (original destination: a published port is DNATed) or a container range.
    local cidr own
    for cidr in 127.0.0.0/8 169.254.0.0/16; do
      printf -- '-A %s -i %s -d %s -j DROP\n' "$CHAIN_FWD" "$EGRESS_BRIDGE" "$cidr"
    done
    for own in "$MGMT" "$DATA"; do
      if [[ -n $own ]]; then
        printf -- '-A %s -i %s -m conntrack --ctorigdst %s -j DROP\n' "$CHAIN_FWD" "$EGRESS_BRIDGE" "$own"
      fi
    done
    while read -r cidr; do
      if [[ -n $cidr ]]; then
        printf -- '-A %s -i %s -d %s -j DROP\n' "$CHAIN_FWD" "$EGRESS_BRIDGE" "$cidr"
      fi
    done <<<"$EGRESS_REFUSE"
    printf -- '-A %s -i %s ! -o %s -j DROP\n' "$CHAIN_FWD" "$EGRESS_BRIDGE" "$EGRESS_IF"
  else
    printf -- '-A %s -i %s -j DROP\n' "$CHAIN_FWD" "$EGRESS_BRIDGE"
  fi
  if [[ -n $MGMT_IF && -n $DATA_IF && $LINKED -eq 0 ]]; then
    printf -- '-A %s -i %s -m conntrack --ctorigdst %s -j DROP\n' "$CHAIN_FWD" "$DATA_IF" "$MGMT"
  fi
  local role proto port addr ifc
  while read -r role proto port; do
    if [[ $role == mgmt ]]; then addr=$MGMT ifc=$MGMT_IF; else addr=$DATA ifc=$DATA_IF; fi
    [[ -n $ifc ]] || continue
    printf -- '-A %s -i %s -p %s -m conntrack --ctorigdst %s --ctorigdstport %s -j RETURN\n' \
      "$CHAIN_FWD" "$ifc" "$proto" "$addr" "$port"
  done < <(active_ports)
  # Baseline: every other connection Docker DNATs (a published port on any host address, from
  # any interface, including the Docker bridges: no container calls the appliance's own LAN
  # addresses, see the W1-D report) is dropped. Goblin's TURN accept for its session bridge
  # sits earlier in DOCKER-USER (GOBLIN-SESSIONS-FWD) and is not affected.
  printf -- '-A %s -m conntrack --ctstate DNAT -j DROP\n' "$CHAIN_FWD"
  printf -- '-A %s -j RETURN\n' "$CHAIN_FWD"
  printf 'COMMIT\n'
  # W9-1e: SNAT of the egress bridge to the management address, only while open. The match is
  # the bridge's own subnet leaving by the management NIC: POSTROUTING has no input interface
  # (an `-i` there never matches), and the subnet is the bridge's alone (overlap check).
  printf '*nat\n'
  printf ':%s - [0:0]\n' "$CHAIN_SNAT"
  if [[ ${EGRESS_OPEN:-0} -eq 1 ]]; then
    printf -- '-A %s -s %s -o %s -j SNAT --to-source %s\n' "$CHAIN_SNAT" "$EGRESS_SUBNET" "$EGRESS_IF" "$EGRESS_SRC"
  fi
  printf 'COMMIT\n'
}

render_v6() {
  printf '*filter\n'
  printf ':INPUT DROP [0:0]\n'
  printf ':%s - [0:0]\n' "$CHAIN_IN"
  printf -- '-A %s -i lo -j ACCEPT\n' "$CHAIN_IN"
  printf -- '-A %s -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n' "$CHAIN_IN"
  printf -- '-A %s -m conntrack --ctstate INVALID -j DROP\n' "$CHAIN_IN"
  # Ruling W9-1 EGRESS-PIN: the bridge's link-local addresses never reach the box either.
  printf -- '-A %s -i %s -j DROP\n' "$CHAIN_IN" "$EGRESS_BRIDGE"
  local t
  # Errors and neighbour discovery (NDP only with hop limit 255, i.e. on-link).
  for t in 1 2 3 4; do
    printf -- '-A %s -p ipv6-icmp -m icmp6 --icmpv6-type %s -j ACCEPT\n' "$CHAIN_IN" "$t"
  done
  for t in 133 134 135 136; do
    printf -- '-A %s -p ipv6-icmp -m icmp6 --icmpv6-type %s -m hl --hl-eq 255 -j ACCEPT\n' "$CHAIN_IN" "$t"
  done
  printf -- '-A %s -p ipv6-icmp -m icmp6 --icmpv6-type 128 -m limit --limit 10/sec --limit-burst 20 -j ACCEPT\n' "$CHAIN_IN"
  printf 'COMMIT\n'
}

ipv6_present() {
  [[ -r /proc/net/if_inet6 ]] && command -v ip6tables >/dev/null 2>&1 && command -v ip6tables-restore >/dev/null 2>&1
}

# --- live helpers --------------------------------------------------------------------------

is_our_jump() { # line from iptables -S DOCKER-USER
  [[ $1 == "-A DOCKER-USER -j $CHAIN_FWD" || $1 =~ ^-A\ DOCKER-USER\ -m\ comment\ --comment\ amastan-fwd-[12]\ -j\ $CHAIN_FWD$ ]]
}

# Prints "ok" or a reason; never changes anything.
docker_user_placement() {
  local -a lines=()
  mapfile -t lines < <(iptables -S DOCKER-USER 2>/dev/null | grep '^-A ' || true)
  local i n=${#lines[@]} last_goblin=0 ret=0 count=0 ours=0
  for ((i = 0; i < n; i++)); do
    if is_our_jump "${lines[i]}"; then
      count=$((count + 1)); ours=$((i + 1))
    elif [[ ${lines[i]} == *"-j GOBLIN-"* ]]; then
      last_goblin=$((i + 1))
    fi
  done
  if ((n > 0)) && [[ ${lines[n - 1]} == "-A DOCKER-USER -j RETURN" ]]; then
    ret=$n
  fi
  if ((count != 1)); then
    printf 'DOCKER-USER has %d jumps to %s (want 1)\n' "$count" "$CHAIN_FWD"
  elif [[ ${lines[ours - 1]} == "-A DOCKER-USER -j $CHAIN_FWD" ]]; then
    printf 'DOCKER-USER jump to %s is untagged\n' "$CHAIN_FWD"
  elif ((ours < last_goblin)); then
    printf 'DOCKER-USER jump to %s is before a Goblin jump\n' "$CHAIN_FWD"
  elif ((ret > 0 && ours > ret)); then
    printf "DOCKER-USER jump to %s is after Docker's final RETURN\n" "$CHAIN_FWD"
  else
    printf 'ok\n'
  fi
}

delete_jump_spec() { # repeatedly delete one exact rule spec (no index involved)
  while iptables -D DOCKER-USER "$@" -j "$CHAIN_FWD" 2>/dev/null; do :; done
}

ensure_docker_user_jump() {
  [[ $(docker_user_placement) == ok ]] && return 0
  local listing new old tag
  listing=$(iptables -S DOCKER-USER | grep '^-A ' || true)
  # The new tag is one nobody uses yet; if both are in use, clear tag 2 first (tag 1 stays).
  new=""
  for tag in "${JUMP_TAGS[@]}"; do
    grep -qF -- "--comment $tag -j $CHAIN_FWD" <<<"$listing" || { new=$tag; break; }
  done
  if [[ -z $new ]]; then
    delete_jump_spec -m comment --comment amastan-fwd-2
    new=amastan-fwd-2
  fi
  # Insert first (before Docker's final RETURN, else at the end), then remove the others by
  # spec: there is never a moment without a jump.
  local -a lines=()
  mapfile -t lines < <(iptables -S DOCKER-USER | grep '^-A ' || true)
  local n=${#lines[@]} pos=$(( ${#lines[@]} + 1 ))
  if ((n > 0)) && [[ ${lines[n - 1]} == "-A DOCKER-USER -j RETURN" ]]; then
    pos=$n
  fi
  iptables -I DOCKER-USER "$pos" -m comment --comment "$new" -j "$CHAIN_FWD"
  for old in "${JUMP_TAGS[@]}"; do
    [[ $old == "$new" ]] || delete_jump_spec -m comment --comment "$old"
  done
  delete_jump_spec
  [[ $(docker_user_placement) == ok ]] || fail "could not place the DOCKER-USER jump: $(docker_user_placement)"
}

ensure_input_jump() {
  local tool=$1
  "$tool" -C INPUT -j "$CHAIN_IN" 2>/dev/null || "$tool" -A INPUT -j "$CHAIN_IN"
}

input_jump_count() {
  local tool=$1
  "$tool" -S INPUT | grep -cx -- "-A INPUT -j $CHAIN_IN" || true
}

snapshot() {
  local tool=$1
  shift
  local c
  for c in "$@"; do
    "$tool" -S "$c"
  done
}

sha() { sha256sum | awk '{print $1}'; }

refuse_lab() {
  [[ ! -e $LAB_MARKER ]] || die "refusing to change the firewall on the lab appliance ($LAB_MARKER)"
}

# Polls (200 ms steps) until both planes resolve or the time is up.
wait_for_planes() {
  local secs=$1 boot=$2 tries
  tries=$((secs * 5))
  while ((tries > 0)); do
    resolve "$boot"
    [[ $MODE != planes || ( -z $WAIT_MGMT && -z $WAIT_DATA ) ]] && return 0
    sleep 0.2
    tries=$((tries - 1))
  done
  resolve "$boot"
}

# --- recovery after a missing baseline (W1-J) ---------------------------------------------------

RECOVER_UNITS=(docker.socket docker.service amastan-stack.service goblin-session-firewall.service)
RECOVER_LIMIT=3   # recoveries per boot (the count lives on /run, cleared at boot)

baseline_live() {
  iptables -S INPUT 2>/dev/null | grep -qx -- '-P INPUT DROP' || return 1
  [[ $(input_jump_count iptables 2>/dev/null) -eq 1 ]] || return 1
  iptables -S "$CHAIN_FWD" 2>/dev/null | grep -qx -- "-A $CHAIN_FWD -m conntrack --ctstate DNAT -j DROP" || return 1
  egress_drop_live || return 1
  [[ $(docker_user_placement) == ok ]]
}

# The egress bridge is dropped (baseline), or allowed only by one NIC (open): never forwarded freely.
egress_drop_live() {
  iptables -S "$CHAIN_FWD" 2>/dev/null | grep -qxE -- "-A $CHAIN_FWD -i $EGRESS_BRIDGE( ! -o [^ ]+)? -j DROP"
}

# Only on a real systemd host as the real root, or with a test systemctl (honoured only under the
# disposable-VM marker, W9-SEC1): never from an unprivileged user namespace, where systemctl would
# reach the host's systemd.
recovery_allowed() {
  [[ $SYSTEMCTL != "$SYSTEMCTL_FIXED" ]] && return 0
  [[ -d /run/systemd/system ]] || return 1
  local inside outside
  read -r inside outside _ </proc/self/uid_map || return 1
  [[ $inside == 0 && $outside == 0 ]]
}

# The baseline just became live: bring back, once, what failed because it was missing.
recover_units() {
  recovery_allowed || return 0
  local u failed=() start=() stack=0
  for u in "${RECOVER_UNITS[@]}"; do
    "$SYSTEMCTL" is-failed --quiet "$u" 2>/dev/null && failed+=("$u")
  done
  for u in "${failed[@]}"; do
    [[ $u == docker.service || $u == amastan-stack.service ]] && stack=1
  done
  # The stack Requires docker.service: with Docker failed it was left inactive, not failed.
  if [[ $stack -eq 1 && -e $SETUP_DONE ]] && ! "$SYSTEMCTL" is-active --quiet amastan-stack.service 2>/dev/null; then
    [[ " ${failed[*]} " == *" amastan-stack.service "* ]] || start+=(amastan-stack.service)
  fi
  ((${#failed[@]} + ${#start[@]})) || return 0
  # Bounded: a box whose rules keep being lost must not defeat every unit's start limit.
  local count_file=$STATE_DIR/host-firewall.recover-count count=0
  count=$(cat "$count_file" 2>/dev/null || echo 0)
  [[ $count =~ ^[0-9]+$ ]] || count=0
  if ((count >= RECOVER_LIMIT)); then
    [[ -e $count_file.logged ]] && return 0   # said once this boot; the check unit stays failed
    : >"$count_file.logged"
    log "RECOVER: limit reached ($RECOVER_LIMIT this boot); leaving ${failed[*]:-${start[*]}} failed (systemctl reset-failed ${failed[*]:-${start[*]}}; systemctl start ${start[*]:-${failed[*]}} to retry)"
    return 0
  fi
  printf '%s\n' "$((count + 1))" >"$count_file"
  log "RECOVER ($((count + 1))/$RECOVER_LIMIT): baseline live: resetting ${failed[*]:-nothing} and starting what failed"
  if ((${#failed[@]})); then
    "$SYSTEMCTL" reset-failed "${failed[@]}" 2>/dev/null || true
  fi
  for u in "${failed[@]}"; do
    [[ $u == docker.socket ]] || start+=("$u")
  done
  if ((${#start[@]})); then
    "$SYSTEMCTL" --no-block start "${start[@]}" 2>/dev/null || warn "RECOVER: could not start ${start[*]}"
  fi
  return 0
}

# --- commands ------------------------------------------------------------------------------

cmd_render() {
  local v6=0 boot=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --ipv6) v6=1 ;;
      --boot) boot=1 ;;
      *) die "render: unknown option $1" ;;
    esac
    shift
  done
  resolve "$boot"
  egress_resolve
  if [[ $v6 -eq 1 ]]; then render_v6; else render_v4; fi
  report_waiting
  result_code
}

cmd_render_egress_state() {
  [[ $# -eq 0 ]] || die "render-egress-state takes no options"
  resolve 1
  egress_resolve
  printf '%s\n' "$EGRESS_JSON"
}

cmd_render_egress_routes() {
  [[ $# -eq 0 ]] || die "render-egress-routes takes no options"
  resolve 1
  egress_resolve
  render_egress_routes
}

cmd_ports() {
  local scheme=https
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --scheme) shift; scheme=${1:-} ;;
      *) die "ports: unknown option $1" ;;
    esac
    shift
  done
  case "$scheme" in
    https) HTTPS=1 ;;
    http) HTTPS=0 ;;
    *) die "ports: --scheme http|https" ;;
  esac
  local row
  active_ports | sed 's/^/allow /'
  for row in "${DENY_TABLE[@]}"; do
    printf 'deny %s\n' "$row"
  done
}

# Loads the rendered set. Callers have resolved already.
load_rules() {
  local v4 v6=""
  v4=$(render_v4)
  if ipv6_present; then
    v6=$(render_v6)
  fi
  refuse_lab
  [[ $(id -u) -eq 0 ]] || die "apply must run as root"
  command -v iptables-restore >/dev/null 2>&1 || fail "iptables-restore not installed"

  # Build and test first: on any error the rules already loaded stay as they are.
  printf '%s\n' "$v4" | iptables-restore --test --noflush \
    || fail "iptables-restore --test rejected the rule set; previous rules kept"
  if [[ -n $v6 ]]; then
    printf '%s\n' "$v6" | ip6tables-restore --test --noflush \
      || fail "ip6tables-restore --test rejected the rule set; previous rules kept"
  fi

  # Loaded before docker.service: create DOCKER-USER ourselves. Docker keeps an existing
  # DOCKER-USER and its rules; Goblin inserts its jumps at the top later.
  iptables -S DOCKER-USER >/dev/null 2>&1 || iptables -N DOCKER-USER

  printf '%s\n' "$v4" | iptables-restore --noflush || fail "iptables-restore failed"
  ensure_input_jump iptables
  ensure_docker_user_jump
  ensure_snat_jump
  load_egress_routes
  if [[ -n $v6 ]]; then
    printf '%s\n' "$v6" | ip6tables-restore --noflush || fail "ip6tables-restore failed"
    ensure_input_jump ip6tables
  fi

  {
    printf 'mode=%s\n' "$MODE"
    printf 'render4=%s\n' "$(printf '%s\n' "$v4" | sha)"
    printf 'render6=%s\n' "$( [[ -n $v6 ]] && printf '%s\n' "$v6" | sha || printf 'none')"
    waiting_lines
  } >"$STATE_DIR/host-firewall.state.tmp"
  snapshot iptables "$CHAIN_IN" "$CHAIN_FWD" >"$STATE_DIR/host-firewall.v4.tmp"
  if [[ -n $v6 ]]; then
    snapshot ip6tables "$CHAIN_IN" >"$STATE_DIR/host-firewall.v6.tmp"
  else
    : >"$STATE_DIR/host-firewall.v6.tmp"
  fi
  local f
  for f in state v4 v6; do
    chmod 0600 "$STATE_DIR/host-firewall.$f.tmp"
    mv -f "$STATE_DIR/host-firewall.$f.tmp" "$STATE_DIR/host-firewall.$f"
  done
  log "applied (mode=$MODE linked=$LINKED mgmt=${MGMT:-none}/${MGMT_IF:-closed} data=${DATA:-none}/${DATA_IF:-closed} https=$HTTPS)"
  report_waiting
}

lock_state() {
  mkdir -p "$STATE_DIR"
  chmod 0700 "$STATE_DIR" 2>/dev/null || true
  exec 9>"$STATE_DIR/host-firewall.lock"
  flock -w 30 9 || fail "another apply is running"
}

# True when the last apply left the management plane open.
mgmt_was_open() {
  local state=$STATE_DIR/host-firewall.state
  [[ -r $state ]] || return 1
  grep -qx 'mode=planes' "$state" || return 1
  ! grep -qE '^(waiting=mgmt |invalid=)' "$state"
}

cmd_apply() {
  local boot=0 dry=0 wait=0 keep=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --boot) boot=1 ;;
      --dry-run) dry=1 ;;
      --wait) shift; wait=${1:-}; [[ $wait =~ ^[0-9]{1,3}$ ]] || die "apply: --wait SECONDS" ;;
      --keep-mgmt-open) keep=1 ;;
      *) die "apply: unknown option $1" ;;
    esac
    shift
  done
  if [[ $dry -eq 1 ]]; then
    resolve "$boot"
    egress_resolve
    printf '# iptables-restore --noflush (mode=%s linked=%s)\n%s\n' "$MODE" "$LINKED" "$(render_v4)"
    printf '# ip6tables-restore --noflush\n%s\n' "$(render_v6)"
    printf '# then: INPUT -j %s, DOCKER-USER -j %s (after Goblin, before RETURN), INPUT policy DROP\n' \
      "$CHAIN_IN" "$CHAIN_FWD"
    waiting_lines | sed 's/^/# /'
    report_waiting
    result_code
    return
  fi
  lock_state
  if [[ $wait -gt 0 ]]; then
    wait_for_planes "$wait" "$boot"
  else
    resolve "$boot"
  fi
  egress_resolve
  if [[ $keep -eq 1 ]] && mgmt_was_open && [[ -n $WAIT_MGMT || -n $INVALID ]]; then
    printf 'amastan-host-firewall: REFUSED: management plane would close: %s. Nothing loaded; the previous rules stay. Change the management address from the support menu (change-mgmt-address), or fix the link first.\n' \
      "${WAIT_MGMT:-$INVALID}" >&2
    exit $EXIT_MGMT_GUARD
  fi
  load_rules
  egress_publish
  recover_units
  result_code
}

# Timer: reload only when what the planes resolve to has changed since the last apply
# (an address appeared, a NIC got link). Drift of the live rules is verify's job.
cmd_refresh() {
  [[ $# -eq 0 ]] || die "refresh takes no options"
  lock_state
  resolve 1
  egress_resolve
  local state=$STATE_DIR/host-firewall.state have drift
  have=$(grep '^render4=' "$state" 2>/dev/null | cut -d= -f2 || true)
  if [[ -n $have && $have == "$(render_v4 | sha)" ]]; then
    # Same render: repair only if the live rules drifted (Docker flushed a chain, someone
    # set INPUT ACCEPT, the DOCKER-USER jump went away): W1-D re-review N3.
    if drift=$(live_drift) && [[ -z $drift ]]; then
      # Nothing to reload, the baseline is live: still bring back a unit that failed since the
      # last check (W1-J review P3-1). The egress state is written at every check (debounce).
      egress_publish
      recover_units
      result_code
      return
    fi
    log "REPAIR: live rules drifted from the applied set: ${drift//$'\n'/; }: loading again"
  else
    log "planes changed since the last apply: loading again"
  fi
  load_rules
  egress_publish
  recover_units
  result_code
}

# Prints one line per difference between the live rules and the last apply (empty = none).
live_drift() {
  local line
  iptables -S INPUT 2>/dev/null | grep -qx -- '-P INPUT DROP' || echo "INPUT policy is not DROP"
  [[ $(input_jump_count iptables) -eq 1 ]] || echo "INPUT does not jump to $CHAIN_IN exactly once"
  iptables -S "$CHAIN_FWD" 2>/dev/null | grep -qx -- "-A $CHAIN_FWD -m conntrack --ctstate DNAT -j DROP" \
    || echo "$CHAIN_FWD does not drop Docker-published ports (ctstate DNAT)"
  line=$(docker_user_placement)
  [[ $line == ok ]] || echo "$line"
  [[ -r $STATE_DIR/host-firewall.v4 ]] || { echo "no apply record"; return 0; }
  [[ $(snapshot iptables "$CHAIN_IN" "$CHAIN_FWD" 2>/dev/null) == "$(cat "$STATE_DIR/host-firewall.v4")" ]] \
    || echo "live $CHAIN_IN/$CHAIN_FWD rules differ from the applied set"
  if ipv6_present && [[ -s $STATE_DIR/host-firewall.v6 ]]; then
    [[ $(snapshot ip6tables "$CHAIN_IN" 2>/dev/null) == "$(cat "$STATE_DIR/host-firewall.v6")" ]] \
      || echo "live ip6tables $CHAIN_IN rules differ from the applied set"
    ip6tables -S INPUT | grep -qx -- '-P INPUT DROP' || echo "ip6tables INPUT policy is not DROP"
    [[ $(input_jump_count ip6tables) -eq 1 ]] || echo "ip6tables INPUT does not jump to $CHAIN_IN exactly once"
  fi
  return 0
}

cmd_verify() {
  local baseline=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --baseline) baseline=1 ;;
      *) die "verify: unknown option $1" ;;
    esac
    shift
  done
  local bad=0 line
  report() { printf 'DRIFT: %s\n' "$*" >&2; bad=1; }

  # Baseline: what must be live before Docker or the stack may start.
  iptables -S INPUT 2>/dev/null | grep -qx -- '-P INPUT DROP' || report "INPUT policy is not DROP"
  [[ $(input_jump_count iptables) -eq 1 ]] || report "INPUT does not jump to $CHAIN_IN exactly once"
  iptables -S "$CHAIN_FWD" 2>/dev/null | grep -qx -- "-A $CHAIN_FWD -m conntrack --ctstate DNAT -j DROP" \
    || report "$CHAIN_FWD does not drop Docker-published ports (ctstate DNAT)"
  egress_drop_live || report "$CHAIN_FWD does not drop the management egress bridge ($EGRESS_BRIDGE)"
  line=$(docker_user_placement)
  [[ $line == ok ]] || report "$line"
  if [[ $baseline -eq 1 ]]; then
    if [[ $bad -ne 0 ]]; then
      printf 'amastan-host-firewall: baseline missing. Load it with: amastan-host-firewall.sh apply --boot; then: systemctl reset-failed docker.service docker.socket && systemctl start docker.service amastan-stack.service\n' >&2
      exit 1
    fi
    log "baseline ok"
    return 0
  fi

  local state=$STATE_DIR/host-firewall.state v4 v6="" want4 want6
  [[ -r $state ]] || fail "no apply record at $state (run apply)"
  resolve 1
  egress_resolve
  v4=$(render_v4)
  if ipv6_present; then v6=$(render_v6); fi
  want4=$(printf '%s\n' "$v4" | sha)
  want6=none
  [[ -n $v6 ]] && want6=$(printf '%s\n' "$v6" | sha)
  line=$(grep '^render4=' "$state" | cut -d= -f2)
  [[ $line == "$want4" ]] || report "IPv4 rule set changed since the last apply (runtime env, address, link or script)"
  line=$(grep '^render6=' "$state" | cut -d= -f2)
  [[ $line == "$want6" ]] || report "IPv6 rule set changed since the last apply"
  [[ $(snapshot iptables "$CHAIN_IN" "$CHAIN_FWD" 2>/dev/null) == "$(cat "$STATE_DIR/host-firewall.v4")" ]] \
    || report "live $CHAIN_IN/$CHAIN_FWD rules differ from the applied set"
  if [[ -n $v6 ]]; then
    [[ $(snapshot ip6tables "$CHAIN_IN" 2>/dev/null) == "$(cat "$STATE_DIR/host-firewall.v6")" ]] \
      || report "live ip6tables $CHAIN_IN rules differ from the applied set"
    ip6tables -S INPUT | grep -qx -- '-P INPUT DROP' || report "ip6tables INPUT policy is not DROP"
    [[ $(input_jump_count ip6tables) -eq 1 ]] || report "ip6tables INPUT does not jump to $CHAIN_IN exactly once"
  fi
  # A closed plane is not drift, but it is not healthy either: say so and fail.
  [[ -z $INVALID ]] || { printf 'INVALID: %s\n' "$INVALID" >&2; bad=1; }
  [[ -z $WAIT_MGMT ]] || { printf 'WAITING: management plane closed: %s\n' "$WAIT_MGMT" >&2; bad=1; }
  [[ -z $WAIT_DATA ]] || { printf 'WAITING: data plane closed: %s\n' "$WAIT_DATA" >&2; bad=1; }
  [[ $bad -eq 0 ]] || exit 1
  log "verify ok (mode=$MODE linked=$LINKED)"
}


[[ $# -ge 1 ]] || usage
cmd=$1
shift
case "$cmd" in
  render) cmd_render "$@" ;;
  apply) cmd_apply "$@" ;;
  refresh) cmd_refresh "$@" ;;
  verify) cmd_verify "$@" ;;
  ports) cmd_ports "$@" ;;
  render-egress-state) cmd_render_egress_state "$@" ;;
  render-egress-routes) cmd_render_egress_routes "$@" ;;
  -h|--help) usage ;;
  *) die "unknown command: $cmd" ;;
esac
