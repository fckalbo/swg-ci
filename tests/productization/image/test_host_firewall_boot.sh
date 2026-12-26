#!/usr/bin/env bash
# W1-I: the host firewall loads on every boot (QA proof P1-1). The script needs nothing under /tmp
# (systemd-tmpfiles-setup empties it at boot while the unit runs); the units are ordered so Docker,
# Goblin's session firewall and the stack come up after it, and are retried where a first start can
# fail; containers that publish on the data address start even while that address is missing, so a
# late data link needs no restart; a missing data link does not hold the network-online target.
#
# Run: /home/odinzero/vm-work/team/bin/capped -m 4G -- bash tests/productization/image/test_host_firewall_boot.sh
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
FW="$ROOT/packaging/host/firewall/amastan-host-firewall.sh"
# W9-SEC1: the firewall's runtime env, setup.done, state directory, lab marker and systemctl
# (and wait-online's paths) are test-gated: every run with test paths is under the disposable-VM marker.
MARK="$ROOT/tests/productization/with_disposable_marker.sh"
FWD="$ROOT/packaging/host/firewall"
FILES="$ROOT/packaging/image/files"
INST="$ROOT/packaging/image/scripts/01-install-amastan-host.sh"
unset SWG_MGMT_IP SWG_DATA_IP ADMIN_UI_SCHEME SWG_ADMIN_FQDN

work="$(mktemp -d "${TMPDIR:-/tmp}/fwboot.XXXXXX")"
trap 'rm -rf "$work"' EXIT
fail=0
pass() { printf 'PASS: %s\n' "$*"; }
bad() { printf 'FAIL: %s\n' "$*"; fail=1; }

# Read one key from a unit file or drop-in (all values, space-joined).
unit_val() { awk -v k="$2" -F= '$1==k {sub(/^[^=]*=/, ""); printf "%s ", $0}' "$1" 2>/dev/null; }
has_word() { [[ " $1 " == *" $2 "* ]]; }

# --- 1. nothing the script needs lives under /tmp --------------------------------------------
code=$(grep -vE '^[[:space:]]*#' "$FW")
if grep -qE '/tmp|mktemp|TMPDIR' <<<"$code"; then
  bad "the firewall script still uses /tmp, mktemp or TMPDIR: $(grep -nE '/tmp|mktemp|TMPDIR' <<<"$code" | head -3 | tr '\n' ' ')"
else
  pass "the firewall script uses no /tmp, mktemp or TMPDIR"
fi
for f in "$FILES/amastan-host-firewall.service" "$FWD"/*.service "$FWD"/*.conf; do
  grep -vE '^[[:space:]]*#' "$f" | grep -q '/tmp' && bad "${f#"$ROOT"/} refers to /tmp" || true
done
pass "no firewall unit or drop-in refers to /tmp"
UNIT="$FILES/amastan-host-firewall.service"
has_word "$(unit_val "$UNIT" After)" systemd-tmpfiles-setup.service \
  && pass "firewall unit ordered After=systemd-tmpfiles-setup.service" || bad "firewall unit not ordered after systemd-tmpfiles-setup.service"
has_word "$(unit_val "$UNIT" Before)" docker.service && pass "firewall unit still Before=docker.service" || bad "firewall unit lost Before=docker.service"

# --- 2. the boot race, reproduced: something empties the temp directory while apply runs ---------
if ! unshare -rn true 2>/dev/null; then
  bad "unshare -rn unavailable: cannot reproduce the race in a namespace"
else
  cat >"$work/race.sh" <<'RACE'
#!/usr/bin/env bash
set -euo pipefail
FW=$1 work=$2
ip link set lo up
ip link add ens3 type dummy; ip link set ens3 up; ip addr add 10.0.2.15/24 dev ens3
ip link add ens4 type dummy; ip link set ens4 up; ip addr add 10.0.3.15/24 dev ens4
printf "SWG_MGMT_IP='10.0.2.15'\nSWG_DATA_IP='10.0.3.15'\nADMIN_UI_SCHEME='https'\n" >"$work/rt.env"
: >"$work/setup.done"                               # post-Setup: the path that failed on every boot
export AMASTAN_RUNTIME_ENV="$work/rt.env" AMASTAN_SETUP_DONE="$work/setup.done" AMASTAN_HOST_FIREWALL_STATE_DIR="$work/st"
export AMASTAN_LAB_MARKER="$work/no-lab-marker"
mkdir -p "$work/egress"
export AMASTAN_MGMT_EGRESS_STATE="$work/egress/mgmt-egress.json"
mkdir -p "$work/tmp"
export TMPDIR="$work/tmp"                           # stands in for /tmp
# systemd-tmpfiles-setup (D /tmp) emptying /tmp while the unit runs, as fast as it can.
( while :; do find "$work/tmp" -mindepth 1 -delete 2>/dev/null || true; done ) >/dev/null 2>&1 &
cleaner=$!
trap 'kill "$cleaner" 2>/dev/null || true' EXIT
fails=0
for i in $(seq 1 20); do
  rc=0; bash "$FW" apply --boot >/dev/null 2>"$work/err.$i" || rc=$?
  [[ $rc -eq 0 ]] || { fails=$((fails + 1)); cp "$work/err.$i" "$work/err.last"; }
done
kill "$cleaner" 2>/dev/null || true
if [[ $fails -eq 0 ]] && iptables -S INPUT | grep -qx -- '-P INPUT DROP' && bash "$FW" verify >/dev/null 2>&1; then
  echo "PASS: [race] 20 post-Setup boots with /tmp emptied underneath: 0 failures, rules verified"
else
  echo "FAIL: [race] $fails of 20 post-Setup applies failed while /tmp was emptied: $(head -2 "$work/err.last" 2>/dev/null | tr '\n' ' ')"
  exit 1
fi
RACE
  mkdir -p "$work/ns-race"
  if out=$("$MARK" unshare -rn bash "$work/race.sh" "$FW" "$work/ns-race" 2>&1); then printf '%s\n' "$out"
  else printf '%s\n' "$out"; bad "[race] firewall apply fails when /tmp is emptied during boot"; fi
fi

# --- 3. units and drop-ins ------------------------------------------------------------------------
# Goblin's session firewall: after the host firewall (DOCKER-USER exists), retried a bounded number
# of times. Shipped by the image as a drop-in; the vendored unit is not edited.
GD="$FWD/goblin-session-firewall.service.d-10-amastan.conf"
if [[ -f $GD ]]; then
  has_word "$(unit_val "$GD" After)" amastan-host-firewall.service && pass "Goblin firewall drop-in: After=amastan-host-firewall.service" || bad "Goblin drop-in: no After=amastan-host-firewall.service"
  has_word "$(unit_val "$GD" Wants)" amastan-host-firewall.service && pass "Goblin firewall drop-in: Wants=amastan-host-firewall.service" || bad "Goblin drop-in: no Wants"
  [[ $(unit_val "$GD" Restart) == "on-failure " ]] && pass "Goblin firewall drop-in: Restart=on-failure" || bad "Goblin drop-in: Restart=$(unit_val "$GD" Restart)"
  [[ -n $(unit_val "$GD" RestartSec) ]] && [[ $(unit_val "$GD" StartLimitBurst) =~ ^[1-9][0-9]?\ $ ]] && [[ -n $(unit_val "$GD" StartLimitIntervalSec) ]] \
    && pass "Goblin firewall drop-in: retries bounded (RestartSec, StartLimitBurst, StartLimitIntervalSec)" || bad "Goblin drop-in retries not bounded"
else
  bad "no Goblin session firewall drop-in ($GD)"
fi
grep -qF '/etc/systemd/system/goblin-session-firewall.service.d/10-amastan.conf' "$INST" \
  && pass "01-install installs the Goblin drop-in next to the unit scripts/goblin/install-host-firewall.sh installs" || bad "01-install does not install the Goblin drop-in"

# The stack: after the host firewall, and retried if a boot start fails once.
SU="$FILES/amastan-stack.service"
has_word "$(unit_val "$SU" After)" amastan-host-firewall.service && pass "amastan-stack.service After=amastan-host-firewall.service" || bad "stack not ordered after the host firewall"
[[ $(unit_val "$SU" Restart) == "on-failure " ]] && [[ -n $(unit_val "$SU" RestartSec) ]] && [[ $(unit_val "$SU" StartLimitBurst) =~ ^[1-9][0-9]?\ $ ]] \
  && pass "amastan-stack.service: Restart=on-failure, bounded" || bad "amastan-stack.service has no bounded Restart=on-failure"

# Docker: data-address publishes must not depend on the address being up.
DD="$FWD/docker.service.d-amastan-host-firewall.conf"
pre=$(unit_val "$DD" ExecStartPre)
[[ $pre == *"/usr/sbin/sysctl -w net.ipv4.ip_nonlocal_bind=1"* ]] && pass "Docker drop-in sets net.ipv4.ip_nonlocal_bind=1 before Docker starts" || bad "Docker drop-in does not set ip_nonlocal_bind: $pre"
[[ $pre == *"verify --baseline"* ]] && pass "Docker drop-in still requires the live baseline" || bad "Docker drop-in lost verify --baseline"

# network-online (W1-I review P3-3): after Setup, wait for the management interface only (it
# carries the default route and the DNS servers), briefly; before Setup, or when the management
# interface cannot be found, any one link. A missing data link must not hold Docker.
WD="$FILES/systemd-networkd-wait-online.service.d-90-amastan.conf"
WW="$FWD/amastan-wait-online"
if [[ -f $WD ]]; then
  ex=$(grep -E '^ExecStart=' "$WD" || true)
  [[ $(head -1 <<<"$ex") == "ExecStart=" && $(sed -n 2p <<<"$ex") == "ExecStart=/opt/amastan/packaging/host/firewall/amastan-wait-online" ]] \
    && pass "wait-online drop-in resets ExecStart and runs amastan-wait-online" || bad "wait-online drop-in: $ex"
  amastan_dropin=90-amastan.conf
  netplan_dropin=10-netplan.conf
  [[ $amastan_dropin > $netplan_dropin ]] && pass "wait-online drop-in sorts after netplan's 10-netplan.conf (it wins)" || bad "drop-in name sorts before netplan's"
else
  bad "no systemd-networkd-wait-online drop-in ($WD)"
fi
grep -qF '/etc/systemd/system/systemd-networkd-wait-online.service.d/90-amastan.conf' "$INST" \
  && pass "01-install installs the wait-online drop-in" || bad "01-install does not install the wait-online drop-in"
if [[ -x $WW ]]; then
  nd="$work/networkd"; mkdir -p "$nd"
  printf '[Match]\nName=enp0s2\n\n[Network]\nAddress=10.0.2.15/24\nDNS=10.0.2.3\n' >"$nd/10-netplan-enp0s2.network"
  printf '[Match]\nName=enp0s3\n\n[Network]\nAddress=10.0.3.15/24\n' >"$nd/10-netplan-enp0s3.network"
  printf '#!/bin/sh\necho "$@"\n' >"$work/fake-wait-online"; chmod +x "$work/fake-wait-online"
  wo() { env AMASTAN_RUNTIME_ENV="$1" AMASTAN_NETWORKD_DIR="$nd" AMASTAN_WAIT_ONLINE_BIN="$work/fake-wait-online" "$MARK" "$WW"; }
  printf "SWG_MGMT_IP='10.0.2.15'\nSWG_DATA_IP='10.0.3.15'\n" >"$work/wo-setup.env"
  : >"$work/wo-pre.env"
  printf "SWG_MGMT_IP='10.0.9.9'\n" >"$work/wo-nomatch.env"
  [[ $(wo "$work/wo-setup.env") == "-i enp0s2:routable --timeout=30" ]] && pass "after Setup: waits for the management interface (enp0s2:routable, 30 s)" || bad "after Setup: $(wo "$work/wo-setup.env")"
  [[ $(wo "$work/wo-pre.env") == "--any --timeout=30" ]] && pass "before Setup: any one link" || bad "before Setup: $(wo "$work/wo-pre.env")"
  [[ $(wo "$work/wo-nomatch.env") == "--any --timeout=30" ]] && pass "management address in no networkd file: any one link (never blocks)" || bad "no match: $(wo "$work/wo-nomatch.env")"
  [[ $(wo "$work/missing.env") == "--any --timeout=30" ]] && pass "no runtime env: any one link" || bad "no env: $(wo "$work/missing.env")"
  grep -vE '^[[:space:]]*#' "$WW" | grep -qE '/tmp|mktemp' && bad "amastan-wait-online uses /tmp" || pass "amastan-wait-online uses no /tmp"
else
  bad "no executable $WW"
fi
grep -qF 'amastan-wait-online' "$INST" && pass "01-install makes amastan-wait-online executable" || bad "01-install does not handle amastan-wait-online"

# The stack's retry budget really ends (W1-I review P3-2): the start-limit window covers burst x
# (TimeoutStartSec + RestartSec), so attempts that fail by timeout still reach the burst.
budget=$(python3 - "$SU" <<'PY'
import re, sys
vals = {}
for line in open(sys.argv[1]):
    line = line.strip()
    if "=" in line and not line.startswith("#"):
        k, v = line.split("=", 1)
        vals[k] = v.strip()
def secs(v):
    total, units = 0, {"h": 3600, "min": 60, "m": 60, "s": 1, "": 1}
    for n, u in re.findall(r"(\d+)\s*(h|min|m|s|)", v):
        total += int(n) * units[u]
    return total
burst = int(vals.get("StartLimitBurst", "0"))
need = burst * (secs(vals.get("TimeoutStartSec", "90s")) + secs(vals.get("RestartSec", "100ms")))
have = secs(vals.get("StartLimitIntervalSec", "0"))
print(f"{have} {need} {burst}")
PY
)
read -r have need burst <<<"$budget"
[[ $burst -ge 1 && $have -ge $need ]] && pass "stack start limit covers the whole retry budget (${have}s >= ${burst} x (timeout + RestartSec) = ${need}s)" \
  || bad "stack start limit window ${have}s < ${need}s: attempts that fail by timeout retry for ever"
# Deliberate restarts count too (boot, Admin UI rename, console modules, support bundle, token
# renewal: W1-I re-review P2): the boot start plus at least 10 deliberate restarts fit the burst.
[[ $((burst - 1)) -ge 10 ]] && pass "stack start limit leaves room for 10 deliberate restarts in the window (burst ${burst})" \
  || bad "stack StartLimitBurst=${burst}: the 5th deliberate restart in the window would leave the stack failed"

# A stack start may restart Goblin's firewall after its own retries hit the start limit (W1-I review
# P4-1): stack-up clears the failed state first, so the restart is not refused for 10 minutes.
SUP="$FILES/amastan-stack-up"
awk '/reset-failed goblin-session-firewall.service/{r=NR} /systemctl restart goblin-session-firewall.service/{s=NR} END{exit !(r && s && r<s)}' "$SUP" \
  && pass "stack-up resets goblin-session-firewall's failed state before restarting it" || bad "stack-up restarts Goblin's firewall without reset-failed first"

if command -v systemd-analyze >/dev/null 2>&1; then
  sa=$(systemd-analyze verify "$UNIT" "$SU" "$FWD/amastan-host-firewall-check.service" 2>&1 \
    | grep -E 'amastan-' | grep -vE 'is not executable|No such file or directory|Failed to prepare filename|not found' || true)
  [[ -z $sa ]] && pass "systemd-analyze verify: firewall, stack and check units parse" || bad "systemd-analyze verify: $sa"
fi

# Support text (QA P3-2): after a fail-closed Docker start, reset-failed is needed before start.
if unshare -rn true 2>/dev/null; then
  hint=$("$MARK" unshare -rn env AMASTAN_HOST_FIREWALL_STATE_DIR="$work/st-hint" bash "$FW" verify --baseline 2>&1 || true)
  grep -qF 'systemctl reset-failed docker.service docker.socket' <<<"$hint" \
    && pass "verify --baseline failure tells support to reset-failed docker.service docker.socket" || bad "no reset-failed hint: $hint"
fi
grep -qF 'systemctl reset-failed docker.service docker.socket' "$FW" && pass "support procedure in the script header names reset-failed" || bad "script header has no reset-failed step"
grep -qE 'systemd-networkd-wait-online.*failed.*expected and harmless|wait-online.*30 s.*expected and harmless' "$FW" \
  && pass "support text: wait-online failed after its 30 s timeout with the management link down is expected" || bad "support text does not explain the wait-online failure"

# --- 4. late data link: the data plane comes back with no restart ----------------------------------
# Docker binds its published ports (docker-proxy) on the data address. Without that address the
# bind fails and the container stays "Exited (128)", and nothing retries it (QA boot #2). With
# ip_nonlocal_bind the publish succeeds at boot; the plane opens when the link comes (timer refresh).
if unshare -rnm true 2>/dev/null; then
  cat >"$work/late.sh" <<'LATE'
#!/usr/bin/env bash
set -euo pipefail
FW=$1 work=$2 dropin=$3
ok() { printf 'PASS: [late-link] %s\n' "$*"; }
ko() { printf 'FAIL: [late-link] %s\n' "$*"; rc=1; }
rc=0
mount -t tmpfs tmpfs /run
ip link set lo up
for ns in land ctr; do ip netns add "$ns"; nsenter --net="/run/netns/$ns" ip link set lo up; done
ip link add ens3 type dummy; ip link set ens3 up; ip addr add 10.0.2.15/24 dev ens3
ip link add ens4 type veth peer name d0; ip link set d0 netns land
nsenter --net=/run/netns/land ip addr add 10.0.3.100/24 dev d0; nsenter --net=/run/netns/land ip link set d0 up
nsenter --net=/run/netns/land ip route add default via 10.0.3.15
ip link add dkr0 type veth peer name c0; ip link set c0 netns ctr
ip addr add 10.99.0.1/24 dev dkr0; ip link set dkr0 up
nsenter --net=/run/netns/ctr ip addr add 10.99.0.2/24 dev c0; nsenter --net=/run/netns/ctr ip link set c0 up
nsenter --net=/run/netns/ctr ip route add default via 10.99.0.1
sysctl -qw net.ipv4.ip_forward=1
# ens4 has no link and no address yet: the data NIC is down at boot.
bindtest() { python3 -c 'import socket,sys
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    s.bind(("10.0.3.15", 443)); print("bound")
except OSError as e:
    print("errno", e.errno)'; }
[[ $(bindtest) == "errno 99" ]] && ok "cause reproduced: binding a publish on the missing data address fails (EADDRNOTAVAIL)" || ko "bind did not fail without nonlocal_bind: $(bindtest)"
# The Docker drop-in's own sysctl line, run as Docker's ExecStartPre would.
line=$(awk -F= '$1=="ExecStartPre" && /ip_nonlocal_bind/ {sub(/^[^=]*=/, ""); print; exit}' "$dropin")
[[ -n $line ]] || { ko "no ip_nonlocal_bind line in the Docker drop-in"; exit 1; }
${line/\/usr\/sbin\/sysctl/sysctl} >/dev/null
[[ $(bindtest) == "bound" ]] && ok "with the drop-in's sysctl the publish binds although the address is missing" || ko "bind still fails: $(bindtest)"
printf "SWG_MGMT_IP='10.0.2.15'\nSWG_DATA_IP='10.0.3.15'\nADMIN_UI_SCHEME='https'\n" >"$work/rt.env"; : >"$work/setup.done"
export AMASTAN_RUNTIME_ENV="$work/rt.env" AMASTAN_SETUP_DONE="$work/setup.done" AMASTAN_HOST_FIREWALL_STATE_DIR="$work/st"
export AMASTAN_LAB_MARKER="$work/no-lab-marker"
mkdir -p "$work/egress"
export AMASTAN_MGMT_EGRESS_STATE="$work/egress/mgmt-egress.json"
# A stub systemctl records any restart the firewall would ask for.
mkdir -p "$work/bin"; printf '#!/bin/sh\necho "$@" >>"%s"\n' "$work/systemctl.log" >"$work/bin/systemctl"; chmod +x "$work/bin/systemctl"
export PATH="$work/bin:$PATH"
code=0; bash "$FW" apply --boot >/dev/null 2>&1 || code=$?
[[ $code -eq 3 ]] && ok "boot with the data NIC down: loaded, data plane waiting (exit 3)" || ko "apply --boot exit $code"
# "Docker" publishes 443 on the data address at boot: DNAT plus a bound proxy socket, as dockerd does.
iptables -t nat -A PREROUTING -d 10.0.3.15 -p tcp --dport 443 -j DNAT --to-destination 10.99.0.2:443
iptables -A FORWARD -j DOCKER-USER; iptables -A FORWARD -j ACCEPT
python3 -c 'import socket,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("10.0.3.15", 443)); s.listen(1); time.sleep(60)' >/dev/null 2>&1 &
proxy=$!
nsenter --net=/run/netns/ctr python3 -c 'import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 443)); s.listen(8)
while True:
    c, _ = s.accept(); c.sendall(b"ok\n"); c.close()' >/dev/null 2>&1 &
ctr=$!
trap 'kill "$proxy" "$ctr" 2>/dev/null || true' EXIT
sleep 0.5
kill -0 "$proxy" 2>/dev/null && ok "the data-address publish is up at boot without the address (no Exited (128))" || ko "publish died"
# The link comes up: networkd adds the address. Nothing restarts the container.
ip link set ens4 up; ip addr add 10.0.3.15/24 dev ens4
code=0; bash "$FW" refresh >/dev/null 2>&1 || code=$?
[[ $code -eq 0 ]] && ok "one timer refresh after the link: data plane open" || ko "refresh exit $code"
reach() { nsenter --net=/run/netns/land python3 -c 'import socket,sys
try:
    s = socket.create_connection(("10.0.3.15", 443), 1.0); s.settimeout(1.0); sys.exit(0 if s.recv(3) == b"ok\n" else 1)
except OSError:
    sys.exit(1)'; }
reach && ok "data PC reaches the proxy port on the late data address, no container restart" || ko "data PC cannot reach 443 after the link came up"
[[ ! -s $work/systemctl.log ]] && ok "no restart of the stack or Docker was needed (0 systemctl calls from the firewall)" || ko "the firewall called systemctl: $(cat "$work/systemctl.log")"
code=0; bash "$FW" refresh >/dev/null 2>&1 || code=$?
[[ $code -eq 0 && ! -s $work/systemctl.log ]] && ok "a second refresh with nothing changed is quiet and does nothing" || ko "second refresh: exit $code"
exit $rc
LATE
  mkdir -p "$work/ns-late"
  if out=$("$MARK" unshare -rnm bash "$work/late.sh" "$FW" "$work/ns-late" "$DD" 2>&1 </dev/null); then printf '%s\n' "$out"
  else printf '%s\n' "$out"; bad "[late-link] data plane after a late link"; fi
else
  bad "unshare -rnm unavailable: cannot run the late-link check"
fi

# --- 5. late management link (W1-I review P3-4): the data plane serves throughout; the Admin UI
# and SSH come back after the link with one refresh and no restart.
if unshare -rnm true 2>/dev/null; then
  cat >"$work/late-mgmt.sh" <<'LATEM'
#!/usr/bin/env bash
set -euo pipefail
FW=$1 work=$2 dropin=$3
ok() { printf 'PASS: [late-mgmt] %s\n' "$*"; }
ko() { printf 'FAIL: [late-mgmt] %s\n' "$*"; rc=1; }
rc=0
mount -t tmpfs tmpfs /run
ip link set lo up
for ns in lanm land ctr; do ip netns add "$ns"; nsenter --net="/run/netns/$ns" ip link set lo up; done
pair() { # appliance-if ns ns-if ns-ip
  ip link add "$1" type veth peer name "$3"; ip link set "$3" netns "$2"
  nsenter --net="/run/netns/$2" ip addr add "$4/24" dev "$3"; nsenter --net="/run/netns/$2" ip link set "$3" up
}
pair ens3 lanm m0 10.0.2.100          # management NIC: no address on the appliance side yet
pair ens4 land d0 10.0.3.100
ip addr add 10.0.3.15/24 dev ens4; ip link set ens4 up
nsenter --net=/run/netns/lanm ip route add default via 10.0.2.15
nsenter --net=/run/netns/land ip route add default via 10.0.3.15
ip link add dkr0 type veth peer name c0; ip link set c0 netns ctr
ip addr add 10.99.0.1/24 dev dkr0; ip link set dkr0 up
nsenter --net=/run/netns/ctr ip addr add 10.99.0.2/24 dev c0; nsenter --net=/run/netns/ctr ip link set c0 up
nsenter --net=/run/netns/ctr ip route add default via 10.99.0.1
sysctl -qw net.ipv4.ip_forward=1
line=$(awk -F= '$1=="ExecStartPre" && /ip_nonlocal_bind/ {sub(/^[^=]*=/, ""); print; exit}' "$dropin")
${line/\/usr\/sbin\/sysctl/sysctl} >/dev/null
printf "SWG_MGMT_IP='10.0.2.15'\nSWG_DATA_IP='10.0.3.15'\nADMIN_UI_SCHEME='https'\n" >"$work/rt.env"; : >"$work/setup.done"
export AMASTAN_RUNTIME_ENV="$work/rt.env" AMASTAN_SETUP_DONE="$work/setup.done" AMASTAN_HOST_FIREWALL_STATE_DIR="$work/st"
export AMASTAN_LAB_MARKER="$work/no-lab-marker"
mkdir -p "$work/egress"
export AMASTAN_MGMT_EGRESS_STATE="$work/egress/mgmt-egress.json"
mkdir -p "$work/bin"; printf '#!/bin/sh\necho "$@" >>"%s"\n' "$work/systemctl.log" >"$work/bin/systemctl"; chmod +x "$work/bin/systemctl"
export PATH="$work/bin:$PATH"
code=0; bash "$FW" apply --boot >/dev/null 2>"$work/err" || code=$?
[[ $code -eq 3 ]] && grep -q 'WAITING: management plane closed' "$work/err" && ok "boot with the management NIC down: management plane waiting, data plane open" || ko "apply --boot exit $code: $(cat "$work/err")"
# "Docker" at boot: Admin UI 8443 on the absent management address, proxy 443 on the data address.
for spec in "10.0.2.15 8443" "10.0.3.15 443"; do
  read -r a p <<<"$spec"
  iptables -t nat -A PREROUTING -d "$a" -p tcp --dport "$p" -j DNAT --to-destination "10.99.0.2:$p"
done
iptables -A FORWARD -j DOCKER-USER; iptables -A FORWARD -j ACCEPT
cat >"$work/listen.py" <<'PYL'
import socket, sys, threading
def serve(h, p):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((h, p)); s.listen(8)
    while True:
        c, _ = s.accept(); c.sendall(b"ok\n"); c.close()
for spec in sys.argv[1:]:
    h, p = spec.rsplit(":", 1); threading.Thread(target=serve, args=(h, int(p)), daemon=True).start()
threading.Event().wait()
PYL
nsenter --net=/run/netns/ctr python3 "$work/listen.py" 0.0.0.0:8443 0.0.0.0:443 >/dev/null 2>&1 </dev/null &
l1=$!
# Host-side listeners bound at boot on the absent management address: docker-proxy for 8443, sshd.
python3 "$work/listen.py" 10.0.2.15:8443 10.0.2.15:22 >/dev/null 2>&1 </dev/null &
l2=$!
trap 'kill "$l1" "$l2" 2>/dev/null || true' EXIT
sleep 0.5
kill -0 "$l2" 2>/dev/null && ok "management publishes and sshd bind at boot without the management address" || ko "host listener died (bind on the absent management address)"
reach() { nsenter --net="/run/netns/$1" python3 -c 'import socket,sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 1.0); s.settimeout(1.0); sys.exit(0 if s.recv(3) == b"ok\n" else 1)
except OSError:
    sys.exit(1)' "$2" "$3"; }
reach land 10.0.3.15 443 && ok "data plane serves while the management link is down" || ko "data plane not serving"
reach lanm 10.0.2.15 8443 && ko "Admin UI answered before its plane opened" || ok "Admin UI closed while the management plane waits"
ip addr add 10.0.2.15/24 dev ens3; ip link set ens3 up        # the management link comes up
code=0; bash "$FW" refresh >/dev/null 2>&1 || code=$?
[[ $code -eq 0 ]] && ok "one timer refresh after the link: both planes open" || ko "refresh exit $code"
reach lanm 10.0.2.15 8443 && ok "management PC reaches the Admin UI, no restart" || ko "Admin UI unreachable after the link"
reach lanm 10.0.2.15 22 && ok "management PC reaches SSH, no restart" || ko "SSH unreachable after the link"
reach land 10.0.3.15 443 && ok "data plane still serves after the management plane opened" || ko "data plane lost"
reach land 10.0.2.15 8443 && ko "data PC reached the Admin UI" || ok "data PC still cannot reach the Admin UI"
[[ ! -s $work/systemctl.log ]] && ok "no restart was needed (0 systemctl calls)" || ko "systemctl called: $(cat "$work/systemctl.log")"
exit $rc
LATEM
  mkdir -p "$work/ns-late-mgmt"
  if out=$("$MARK" unshare -rnm bash "$work/late-mgmt.sh" "$FW" "$work/ns-late-mgmt" "$DD" 2>&1 </dev/null); then printf '%s\n' "$out"
  else printf '%s\n' "$out"; bad "[late-mgmt] management plane after a late link"; fi
else
  bad "unshare -rnm unavailable: cannot run the late-management check"
fi

# --- 6. recovery after a boot-firewall failure (W1-J, F-102, re-proof item 8) ----------------------
# The baseline fails at boot (lab marker), Docker reaches its start limit, the stack and Goblin's
# firewall fail. Once the baseline goes live (timer refresh), the firewall brings them back once.
# systemd is modelled by a fake systemctl that keeps unit states in files and, like the units,
# starts Docker only through its ExecStartPre `verify --baseline` and the stack only with Docker up.
SU="${SU:-$FILES/amastan-stack.service}"
grep -qxF 'ExecStartPost=-/usr/bin/systemctl --no-block start amastan-stack.service' "$DD" \
  && pass "Docker drop-in pulls the stack after every successful Docker start (W1-J review P2-1)" || bad "Docker drop-in does not start the stack after Docker starts"
grep -qE 'restart(ing)? Docker.*restarts the stack|docker-ce.*restarts the stack' "$FW" && grep -q '12 starts per 6 h' "$FW" \
  && pass "support text: a Docker restart (or docker-ce upgrade) restarts the stack and uses one of its 12 starts per 6 h" || bad "support text lacks the Docker-restart note"
grep -qE '^Requires=.*docker\.service' "$SU" && pass "amastan-stack.service Requires=docker.service (no start burnt while Docker is down)" \
  || bad "amastan-stack.service does not Require docker.service: instant failures spend its start limit"
if unshare -rn true 2>/dev/null; then
  cat >"$work/recover.sh" <<'RECOVER'
#!/usr/bin/env bash
set -euo pipefail
FW=$1 work=$2 dropin=$3
ok() { printf 'PASS: [recover] %s\n' "$*"; }
ko() { printf 'FAIL: [recover] %s\n' "$*"; rc=1; }
rc=0
ip link set lo up
ip link add ens3 type dummy; ip link set ens3 up; ip addr add 10.0.2.15/24 dev ens3
ip link add ens4 type dummy; ip link set ens4 up; ip addr add 10.0.3.15/24 dev ens4
printf "SWG_MGMT_IP='10.0.2.15'\nSWG_DATA_IP='10.0.3.15'\nADMIN_UI_SCHEME='https'\n" >"$work/rt.env"; : >"$work/setup.done"
export AMASTAN_RUNTIME_ENV="$work/rt.env" AMASTAN_SETUP_DONE="$work/setup.done" AMASTAN_HOST_FIREWALL_STATE_DIR="$work/st"
export AMASTAN_LAB_MARKER="$work/lab-appliance"
mkdir -p "$work/egress"
export AMASTAN_MGMT_EGRESS_STATE="$work/egress/mgmt-egress.json"
units="$work/units"; mkdir -p "$units"
cat >"$work/fake-systemctl" <<FAKE
#!/usr/bin/env bash
# Fake systemd: unit state in $units/<unit>; every call logged.
set -u
echo "\$*" >>"$work/systemctl.log"
st() { cat "$units/\$1" 2>/dev/null || echo inactive; }
nb=0; [[ \${1:-} == --no-block ]] && { nb=1; shift; }
cmd=\$1; shift
case "\$cmd" in
  is-failed) [[ \${1:-} == --quiet ]] && shift; [[ \$(st "\$1") == failed ]] ;;
  is-active) [[ \${1:-} == --quiet ]] && shift; [[ \$(st "\$1") == active ]] ;;
  reset-failed) for u in "\$@"; do [[ \$(st "\$u") == failed ]] && echo inactive >"$units/\$u"; done; exit 0 ;;
  start)
    for u in docker.service amastan-stack.service goblin-session-firewall.service; do
      want=0; for a in "\$@"; do [[ \$a == "\$u" ]] && want=1; done; [[ \$want -eq 1 ]] || continue
      case \$u in
        docker.service)
          if bash "$FW" verify --baseline >/dev/null 2>&1; then
            echo active >"$units/\$u"
            # Docker's ExecStartPost lines, from the real drop-in, as systemd runs them.
            while IFS= read -r post; do
              post=\${post#-}
              post=\${post//\/usr\/bin\/systemctl/$work/fake-systemctl}
              post=\${post//\/opt\/amastan\/packaging\/host\/firewall\/amastan-host-firewall.sh/bash $FW}
              eval "\$post" >/dev/null 2>&1 || true
            done < <(sed -n 's/^ExecStartPost=//p' "$dropin")
          else
            echo failed >"$units/\$u"
          fi ;;
        amastan-stack.service) if [[ \$(st docker.service) == active ]]; then echo active >"$units/\$u"; else echo failed >"$units/\$u"; fi ;;
        *) echo active >"$units/\$u" ;;
      esac
    done; exit 0 ;;
  *) exit 0 ;;
esac
FAKE
chmod +x "$work/fake-systemctl"
export AMASTAN_FW_SYSTEMCTL="$work/fake-systemctl"
starts() { grep -cE '(^| )start ' "$work/systemctl.log" 2>/dev/null || true; }

# Boot with the boot unit failing (lab marker): nothing loads.
: >"$AMASTAN_LAB_MARKER"
code=0; bash "$FW" apply --boot >/dev/null 2>&1 || code=$?
[[ $code -ne 0 ]] && ! iptables -S INPUT | grep -qx -- '-P INPUT DROP' && ok "boot unit fails (lab marker): no baseline, box fails closed" || ko "boot unit exit $code"
# What systemd did meanwhile (re-proof): Docker hit its start limit, the stack and Goblin failed.
for u in docker.socket docker.service amastan-stack.service goblin-session-firewall.service; do echo failed >"$units/$u"; done
code=0; bash "$FW" refresh >/dev/null 2>&1 || code=$?
[[ $(starts) -eq 0 ]] && ok "while the baseline cannot load (marker still there) nothing starts Docker or the stack" || ko "started units without a baseline: $(cat "$work/systemctl.log")"
# The marker goes away; the check timer runs.
rm -f "$AMASTAN_LAB_MARKER"
code=0; bash "$FW" refresh >"$work/out" 2>&1 || code=$?
[[ $code -eq 0 ]] && iptables -S INPUT | grep -qx -- '-P INPUT DROP' && ok "timer refresh loads the baseline" || ko "refresh exit $code: $(cat "$work/out")"
grep -q 'RECOVER' "$work/out" && ok "the refresh logs RECOVER with the units it brings back" || ko "no RECOVER line: $(cat "$work/out")"
for u in docker.service amastan-stack.service goblin-session-firewall.service; do
  [[ $(cat "$units/$u") == active ]] && ok "$u back without a manual step" || ko "$u is $(cat "$units/$u")"
done
[[ $(cat "$units/docker.socket") != failed ]] && ok "docker.socket no longer failed" || ko "docker.socket still failed"
[[ $(grep -c 'start .*docker.service' "$work/systemctl.log" || true) -eq 1 ]] && ok "the recovery started the units once (one start call naming docker.service)" || ko "start calls: $(cat "$work/systemctl.log")"
: >"$work/systemctl.log"
bash "$FW" refresh >/dev/null 2>&1 || true
[[ $(starts) -eq 0 ]] && ! grep -q reset-failed "$work/systemctl.log" && ok "a second refresh does nothing (no reset, no start)" || ko "second refresh: $(cat "$work/systemctl.log")"
# Everything running, the baseline lost and repaired: the recovery step does nothing.
iptables -F AMASTAN-FWD; iptables -P INPUT ACCEPT
: >"$work/systemctl.log"
bash "$FW" refresh >/dev/null 2>&1 || true
iptables -S INPUT | grep -qx -- '-P INPUT DROP' && [[ $(starts) -eq 0 ]] && ! grep -q reset-failed "$work/systemctl.log" \
  && ok "baseline repaired while everything runs: no reset, no start" || ko "repair with units running: $(cat "$work/systemctl.log")"
# Docker failed only (the stack never ran: Requires= left it inactive, not failed): both come back.
echo failed >"$units/docker.service"; echo inactive >"$units/amastan-stack.service"
iptables -P INPUT ACCEPT
: >"$work/systemctl.log"
bash "$FW" refresh >/dev/null 2>&1 || true
[[ $(cat "$units/docker.service") == active && $(cat "$units/amastan-stack.service") == active ]] \
  && ok "Docker failed and the stack left inactive by its dependency: both started" || ko "docker=$(cat "$units/docker.service") stack=$(cat "$units/amastan-stack.service")"
# W1-J review P2-1: Docker's first start fails, its own retry succeeds; the stack (left inactive by
# the dependency failure, not failed) must still start, through Docker's ExecStartPost.
echo inactive >"$units/amastan-stack.service"; echo failed >"$units/docker.service"
"$work/fake-systemctl" reset-failed docker.service; : >"$work/systemctl.log"
"$work/fake-systemctl" start docker.service       # systemd's Restart=always retry
[[ $(cat "$units/docker.service") == active && $(cat "$units/amastan-stack.service") == active ]] \
  && ok "Docker fails once then retries by itself: the stack is started by Docker's post-start" || ko "after Docker's own retry: docker=$(cat "$units/docker.service") stack=$(cat "$units/amastan-stack.service")"
grep -q 'start amastan-stack.service' "$work/systemctl.log" && ok "Docker's ExecStartPost asks for amastan-stack.service" || ko "no stack start from Docker's post-start: $(cat "$work/systemctl.log")"
# W1-J review P3-1: Docker fails while the baseline stays live and nothing changes: the timer's next
# refresh (no reload) still recovers it.
echo failed >"$units/docker.service"; : >"$work/systemctl.log"
bash "$FW" refresh >"$work/out" 2>&1 || true
[[ $(cat "$units/docker.service") == active ]] && ! grep -q 'loading again' "$work/out" \
  && ok "Docker failed after the last check, baseline unchanged: the next refresh recovers it" || ko "docker=$(cat "$units/docker.service"): $(cat "$work/out")"
# W1-J review P3-2: per-boot limit. Count from zero, fail Docker four times.
rm -f "$AMASTAN_HOST_FIREWALL_STATE_DIR/host-firewall.recover-count"
for n in 1 2 3 4; do
  echo failed >"$units/docker.service"
  bash "$FW" refresh >"$work/out.$n" 2>&1 || true
done
[[ $(cat "$AMASTAN_HOST_FIREWALL_STATE_DIR/host-firewall.recover-count" 2>/dev/null) == 3 ]] && ok "recoveries are counted per boot (3)" || ko "recover-count: $(cat "$AMASTAN_HOST_FIREWALL_STATE_DIR/host-firewall.recover-count" 2>/dev/null)"
grep -q 'RECOVER' "$work/out.3" && [[ $(cat "$units/docker.service") == failed ]] && grep -q 'RECOVER: limit reached' "$work/out.4" \
  && ok "the 4th failure in a boot is left failed and logged: RECOVER: limit reached" || ko "limit: $(cat "$work/out.4")"
grep -q 'systemctl reset-failed docker.service' "$work/out.4" && ok "the limit line says how to retry by hand" || ko "no retry hint in: $(cat "$work/out.4")"
exit $rc
RECOVER
  mkdir -p "$work/ns-recover"
  if out=$("$MARK" unshare -rn bash "$work/recover.sh" "$FW" "$work/ns-recover" "$DD" 2>&1 </dev/null); then printf '%s\n' "$out"
  else printf '%s\n' "$out"; bad "[recover] recovery after a boot-firewall failure"; fi
  # Safety: without an explicit test systemctl, the recovery never runs from an unprivileged user
  # namespace (it would talk to the host's systemd).
  mkdir -p "$work/safe/bin"; printf '#!/bin/sh\necho "$@" >>"%s"\n' "$work/safe/calls" >"$work/safe/bin/systemctl"; chmod +x "$work/safe/bin/systemctl"
  "$MARK" unshare -rn env PATH="$work/safe/bin:$PATH" AMASTAN_RUNTIME_ENV=/nonexistent AMASTAN_HOST_FIREWALL_STATE_DIR="$work/safe/st" \
    AMASTAN_LAB_MARKER="$work/safe/none" bash "$FW" apply --boot >/dev/null 2>&1 || true
  [[ ! -s $work/safe/calls ]] && pass "no systemctl call from an unprivileged user namespace without AMASTAN_FW_SYSTEMCTL" || bad "systemctl called from a user namespace: $(cat "$work/safe/calls")"
fi

if [[ $fail -ne 0 ]]; then echo "RESULT: FAIL"; exit 1; fi
echo "RESULT: PASS"
