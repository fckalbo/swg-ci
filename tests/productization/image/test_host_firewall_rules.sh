#!/usr/bin/env bash
# W1-D (F-004): the host firewall script renders a default-deny rule set per interface,
# its published-port table equals what the product compose publishes, and apply/verify
# work for real in a throwaway network namespace (unshare -rn: never the host's firewall).
#
# Run: /home/odinzero/vm-work/team/bin/capped -m 4G -- bash tests/productization/image/test_host_firewall_rules.sh
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
FW="$ROOT/packaging/host/firewall/amastan-host-firewall.sh"
# W9-SEC1: the firewall's runtime env, setup.done, state directory, lab marker and systemctl
# (and wait-online's paths) are test-gated: every run with test paths is under the disposable-VM marker.
MARK="$ROOT/tests/productization/with_disposable_marker.sh"
# The developer shell may export lab addresses; the fixtures must be the only source.
unset SWG_MGMT_IP SWG_DATA_IP ADMIN_UI_SCHEME SWG_ADMIN_FQDN

work="$(mktemp -d "${TMPDIR:-/tmp}/hostfw.XXXXXX")"
trap 'rm -rf "$work"' EXIT
fail=0
pass() { printf 'PASS: %s\n' "$*"; }
bad() { printf 'FAIL: %s\n' "$*"; fail=1; }

[[ -x $FW ]] || { echo "FAIL: $FW missing or not executable"; exit 1; }

# W3-N-r2 P3: --keep-mgmt-open refusal points at the support menu, not the console.
if grep -q 'Change the management address from the console' "$FW"; then
  bad "refusal still says 'from the console' (must name support menu / change-mgmt-address)"
else
  pass "refusal does not send operators only to the console"
fi
grep -q 'support menu' "$FW" && grep -q 'change-mgmt-address' "$FW" \
  && pass "refusal names support menu change-mgmt-address" \
  || bad "refusal must name support menu (change-mgmt-address)"

# --- 1. render from fixture runtime envs (fake `ip` answers the interface and link lookups) --
mkdir -p "$work/bin"
cat >"$work/bin/ip" <<'FAKEIP'
#!/usr/bin/env bash
# fake: ip -o -4 addr show to <ip>  ->  "<n>: <if>    inet <ip>/24 ..."
#       ip -o link show dev <if>     ->  UP, or NO-CARRIER for interfaces listed in $FAKE_NOLINK
if [[ "$1 $2 $3 $4 $5" == "-o -4 addr show to" ]]; then
  while read -r addr ifc; do
    [[ $addr == "$6" ]] && printf '2: %s    inet %s/24 brd + scope global %s\\       valid_lft forever\n' "$ifc" "$addr" "$ifc"
  done <"$FAKE_IP_MAP"
  exit 0
fi
if [[ "$1 $2 $3 $4" == "-o link show dev" ]]; then
  if [[ " ${FAKE_NOLINK:-} " == *" $5 "* ]]; then
    printf '3: %s: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 state DOWN mode DEFAULT\n' "$5"
  else
    printf '3: %s: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP mode DEFAULT\n' "$5"
  fi
  exit 0
fi
exit 1
FAKEIP
chmod +x "$work/bin/ip"

# mgmt 10.0.2.15 on ens3; data 10.0.3.15 on ens4 (isolated) or 10.0.2.16 on ens3 (linked)
printf '10.0.2.15 ens3\n10.0.3.15 ens4\n10.0.2.16 ens3\n' >"$work/ipmap"
mkenv() { # name mgmt data scheme
  { [[ -n $2 ]] && printf "SWG_MGMT_IP='%s'\n" "$2"
    [[ -n $3 ]] && printf "SWG_DATA_IP='%s'\n" "$3"
    [[ -n $4 ]] && printf "ADMIN_UI_SCHEME='%s'\n" "$4"
    printf "SWG_LICENSE_KEY_FILE='/etc/amastan/swg-license.key'\n"; } >"$work/$1.env"
}
mkenv isolated-https 10.0.2.15 10.0.3.15 https
mkenv isolated-http 10.0.2.15 10.0.3.15 http
mkenv linked-https 10.0.2.15 10.0.2.16 https
mkenv mgmt-only 10.0.2.15 "" https
mkenv none "" "" ""
mkenv same 10.0.2.15 10.0.2.15 https
mkenv offbox 10.0.2.15 10.9.9.9 https
mkenv badip 10.0.2.15 10.0.3.999 https

fwr() { # env-name [setup-done 0|1] -- args
  local name=$1 done=$2; shift 2
  local sd="$work/setup.done.$name"
  rm -f "$sd"; [[ $done == 1 ]] && : >"$sd"
  PATH="$work/bin:$PATH" FAKE_IP_MAP="$work/ipmap" AMASTAN_RUNTIME_ENV="$work/$name.env" \
    AMASTAN_SETUP_DONE="$sd" AMASTAN_HOST_FIREWALL_STATE_DIR="$work/state-$name" "$MARK" bash "$FW" "$@"
}
has() { grep -qxF -- "$2" <<<"$1"; }
must() { local out=$1 line=$2 what=$3; has "$out" "$line" && pass "$what" || bad "$what: missing line: $line"; }
mustnot() { local out=$1 pat=$2 what=$3; grep -qE -- "$pat" <<<"$out" && bad "$what: unexpected match /$pat/" || pass "$what"; }
# run: sets OUT (stdout), ERR (stderr), RC
run() { RC=0; OUT=$("$@" 2>"$work/err") || RC=$?; ERR=$(cat "$work/err"); }
DNAT_DROP='-A AMASTAN-FWD -m conntrack --ctstate DNAT -j DROP'
baseline_only() { # out what
  must "$1" '-A AMASTAN-IN -i lo -j ACCEPT' "$2: baseline INPUT (loopback)"
  must "$1" "$DNAT_DROP" "$2: baseline drops every Docker-published port"
  mustnot "$1" 'dport 22|ctorigdstport' "$2: no plane open (no SSH, no published port)"
}

run fwr isolated-https 0 apply --dry-run; iso=$OUT
[[ $RC -eq 0 ]] && pass "apply --dry-run (isolated https) exit 0" || bad "apply --dry-run (isolated https) exited $RC: $ERR"
must "$iso" ':AMASTAN-IN - [0:0]' "dry-run prints iptables-restore input (own chains only)"
mustnot "$iso" '^:(FORWARD|DOCKER-USER|DOCKER|GOBLIN)|^:INPUT [^D]|^:INPUT D[^R]' "dry-run never declares (flushes) a chain we do not own"
# W1-D re-review N2: the INPUT policy is part of the same restore (atomic; --noflush keeps INPUT's rules).
must "$iso" ':INPUT DROP [0:0]' "INPUT policy DROP set inside the iptables-restore input"
[[ $(grep -c '^:INPUT DROP \[0:0\]$' <<<"$iso" || true) -eq 2 ]] && pass "IPv6 restore input sets INPUT DROP too" || bad "INPUT DROP not in both restore inputs"
must "$iso" '-A AMASTAN-IN -i lo -j ACCEPT' "loopback accepted"
must "$iso" '-A AMASTAN-IN -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT' "established accepted"
must "$iso" '-A AMASTAN-IN -p icmp -m icmp --icmp-type 8 -m limit --limit 10/sec --limit-burst 20 -j ACCEPT' "ICMP echo rate-limited"
must "$iso" '-A AMASTAN-IN -d 10.0.2.15/32 -i ens3 -p tcp -m tcp --dport 22 -j ACCEPT' "SSH on the management address and NIC only"
mustnot "$iso" 'dport 22 .*10\.0\.3\.15|10\.0\.3\.15.*dport 22' "no SSH on the data address"
must "$iso" '-A AMASTAN-IN -i ens4 -d 10.0.2.15/32 -j DROP' "INPUT weak-host drop (data NIC -> management address)"
must "$iso" '-A AMASTAN-FWD -i ens4 -m conntrack --ctorigdst 10.0.2.15 -j DROP' "FWD weak-host drop (data NIC -> management address)"
for p in 8080 8443; do
  must "$iso" "-A AMASTAN-FWD -i ens3 -p tcp -m conntrack --ctorigdst 10.0.2.15 --ctorigdstport $p -j RETURN" "mgmt tcp $p allowed (https)"
done
for p in 80 443 8010 8443 4443 3478; do
  must "$iso" "-A AMASTAN-FWD -i ens4 -p tcp -m conntrack --ctorigdst 10.0.3.15 --ctorigdstport $p -j RETURN" "data tcp $p allowed"
done
for p in 3478 49160:49200; do
  must "$iso" "-A AMASTAN-FWD -i ens4 -p udp -m conntrack --ctorigdst 10.0.3.15 --ctorigdstport $p -j RETURN" "data udp $p allowed"
done
must "$iso" "$DNAT_DROP" "every other Docker-published port dropped (baseline, any address, any NIC)"
mustnot "$iso" 'ctorigdstport 9090' "Prometheus 9090 not allowed"
mustnot "$iso" 'sport 67 --dport 68' "no DHCP rule after Setup"
mustnot "$iso" '0\.0\.0\.0|192\.168\.122\.7[89]' "no unspecified or lab address"
first_drop=$(grep -nxF -- "$DNAT_DROP" <<<"$iso" | head -1 | cut -d: -f1 || true)
last_return=$(grep -n -- '--ctorigdstport .* -j RETURN$' <<<"$iso" | tail -1 | cut -d: -f1 || true)
[[ -n $first_drop && -n $last_return && $last_return -lt $first_drop ]] && pass "published-port accepts precede the baseline drop" || bad "rule order: accepts must precede the DNAT drop"
v6=$(sed -n '/^# ip6tables-restore/,/^COMMIT/p' <<<"$iso")
must "$v6" '-A AMASTAN-IN -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT' "IPv6 default-drop mirror present"
mustnot "$v6" 'dport' "IPv6 mirror opens no port"

run fwr isolated-http 0 render; http=$OUT
mustnot "$http" 'ctorigdst 10\.0\.2\.15 --ctorigdstport 8443' "mgmt 8443 closed when the Admin UI is http"
must "$http" '-A AMASTAN-FWD -i ens3 -p tcp -m conntrack --ctorigdst 10.0.2.15 --ctorigdstport 8080 -j RETURN' "mgmt 8080 allowed (http)"

run fwr linked-https 0 render; lnk=$OUT
[[ $RC -eq 0 ]] && pass "linked: exit 0" || bad "linked render exited $RC: $ERR"
mustnot "$lnk" '-i ens3 -d 10\.0\.2\.15/32 -j DROP|-i ens3 -m conntrack --ctorigdst 10\.0\.2\.15 -j DROP' "linked (one NIC): no interface weak-host drop"
must "$lnk" '-A AMASTAN-FWD -i ens3 -p tcp -m conntrack --ctorigdst 10.0.2.16 --ctorigdstport 8010 -j RETURN' "linked: per-address data rules"
must "$lnk" "$DNAT_DROP" "linked: rest dropped"

run fwr none 0 render --boot; pre=$OUT
[[ $RC -eq 0 ]] && pass "before Setup: exit 0" || bad "before Setup render exited $RC"
must "$pre" '-A AMASTAN-IN -p udp -m udp --sport 67 --dport 68 -j ACCEPT' "before Setup: DHCP client replies pass"
baseline_only "$pre" "before Setup"

# W1-D review P1: a missing input never leaves both planes open. The baseline always renders;
# the plane that cannot resolve stays closed, the other plane still loads.
run fwr offbox 1 render --boot
[[ $RC -eq 3 ]] && pass "data address on no interface: exit 3 (waiting), not a refusal" || bad "offbox: exit $RC, want 3 ($ERR)"
grep -q 'WAITING: data plane closed' <<<"$ERR" && pass "offbox: says the data plane is waiting" || bad "offbox: no WAITING line: $ERR"
must "$OUT" '-A AMASTAN-IN -d 10.0.2.15/32 -i ens3 -p tcp -m tcp --dport 22 -j ACCEPT' "offbox: management plane still loads"
must "$OUT" "$DNAT_DROP" "offbox: data-side published ports dropped by the baseline"
mustnot "$OUT" 'ctorigdst 10\.9\.9\.9' "offbox: no data-plane allow"
FAKE_NOLINK=ens4 run fwr isolated-https 1 render --boot
[[ $RC -eq 3 ]] && grep -q 'ens4, which has no link' <<<"$ERR" && pass "data NIC without link: data plane waiting (exit 3)" || bad "no-link: exit $RC ($ERR)"
mustnot "$OUT" 'ctorigdst 10\.0\.3\.15 --ctorigdstport' "no-link: data plane closed"
must "$OUT" '-A AMASTAN-FWD -i ens3 -p tcp -m conntrack --ctorigdst 10.0.2.15 --ctorigdstport 8443 -j RETURN' "no-link: management plane open"
FAKE_NOLINK=ens3 run fwr isolated-https 1 render --boot
[[ $RC -eq 3 ]] && grep -q 'WAITING: management plane closed' <<<"$ERR" && pass "management NIC without link: management plane waiting" || bad "mgmt no-link: exit $RC ($ERR)"
mustnot "$OUT" 'dport 22|ctorigdst 10\.0\.2\.15 --ctorigdstport' "mgmt no-link: management plane closed"
must "$OUT" '-A AMASTAN-FWD -i ens4 -p tcp -m conntrack --ctorigdst 10.0.3.15 --ctorigdstport 443 -j RETURN' "mgmt no-link: data plane open"

run fwr mgmt-only 0 render
[[ $RC -eq 3 ]] && pass "only SWG_MGMT_IP set: exit 3, data plane waiting" || bad "mgmt-only: exit $RC"
must "$OUT" "$DNAT_DROP" "mgmt-only: baseline loaded"
run fwr badip 1 render --boot
[[ $RC -eq 3 ]] && grep -q 'not a usable IPv4' <<<"$ERR" && pass "malformed SWG_DATA_IP: data plane waiting" || bad "badip: exit $RC ($ERR)"
for c in "none 0 render" "none 1 render --boot" "same 0 render"; do
  # shellcheck disable=SC2086
  run fwr $c
  [[ $RC -eq 2 ]] && grep -q INVALID <<<"$ERR" && pass "[$c] invalid env: exit 2, says INVALID" || bad "[$c] exit $RC, want 2 ($ERR)"
  baseline_only "$OUT" "[$c] invalid env"
done
run fwr isolated-https 0 apply --wait x
[[ $RC -eq 2 ]] && pass "apply --wait refuses a non-number" || bad "apply --wait x exited $RC"

# W1-D review P1/P2-1: the units load the baseline before Docker and the network, Docker and the
# stack refuse to start without it, and something retries waiting planes and runs verify.
UNIT="$ROOT/packaging/image/files/amastan-host-firewall.service"
FWD="$ROOT/packaging/host/firewall"
INST="$ROOT/packaging/image/scripts/01-install-amastan-host.sh"
unit_has() { local f=$1 re=$2 what=$3; [[ -f $f ]] && grep -qE -- "$re" "$f" && pass "$what" || bad "$what: /$re/ not in ${f#"$ROOT"/}"; }
unit_has "$UNIT" '^DefaultDependencies=no$' "firewall unit runs early (DefaultDependencies=no)"
unit_has "$UNIT" '^Before=.*network-pre\.target' "firewall unit before network-pre.target"
unit_has "$UNIT" '^Before=.*docker\.service' "firewall unit before docker.service (container restore)"
unit_has "$UNIT" '^Before=.*amastan-stack\.service' "firewall unit before amastan-stack.service"
grep -qE '^After=.*docker\.service' "$UNIT" && bad "firewall unit still ordered After=docker.service" || pass "firewall unit no longer waits for docker.service"
unit_has "$UNIT" '^SuccessExitStatus=2 3$' "a waiting plane does not fail the boot unit (baseline is loaded)"
unit_has "$FWD/docker.service.d-amastan-host-firewall.conf" '^ExecStartPre=/opt/amastan/packaging/host/firewall/amastan-host-firewall\.sh verify --baseline$' "Docker refuses to start without the live baseline"
unit_has "$FWD/amastan-stack.service.d-amastan-host-firewall.conf" '^ExecStartPre=/opt/amastan/packaging/host/firewall/amastan-host-firewall\.sh verify --baseline$' "the stack refuses to start without the live baseline"
unit_has "$FWD/amastan-host-firewall-check.service" '^ExecStart=-/opt/amastan/packaging/host/firewall/amastan-host-firewall\.sh refresh$' "check unit retries waiting planes (refresh)"
unit_has "$FWD/amastan-host-firewall-check.service" '^ExecStart=/opt/amastan/packaging/host/firewall/amastan-host-firewall\.sh verify$' "check unit runs verify (fails visibly)"
unit_has "$FWD/amastan-host-firewall-check.timer" '^OnBootSec=' "check timer runs at boot"
unit_has "$FWD/amastan-host-firewall-check.timer" '^OnUnitActiveSec=' "check timer repeats"
unit_has "$INST" 'docker\.service\.d/10-amastan-host-firewall\.conf' "image installs the Docker drop-in"
unit_has "$INST" 'amastan-stack\.service\.d/10-amastan-host-firewall\.conf' "image installs the stack drop-in"
unit_has "$INST" '^systemctl enable amastan-host-firewall\.service amastan-host-firewall-check\.timer$' "image enables the firewall unit and the check timer"
if command -v systemd-analyze >/dev/null 2>&1 && [[ -f $FWD/amastan-host-firewall-check.timer ]]; then
  sa=$(systemd-analyze verify "$UNIT" "$FWD/amastan-host-firewall-check.service" "$FWD/amastan-host-firewall-check.timer" 2>&1 \
    | grep -E 'amastan-host-firewall' | grep -vE 'is not executable|No such file or directory|Failed to prepare filename' || true)
  [[ -z $sa ]] && pass "systemd-analyze verify: units parse" || bad "systemd-analyze verify: $sa"
fi

# --- 2. compose-derived published ports == the script's table --------------------------------
compose_ok=1
command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 || { bad "docker compose not available: cannot compare the port table (a check that cannot verify fails)"; compose_ok=0; }
if [[ $compose_ok -eq 1 ]]; then
  tree="$work/opt-amastan"; mkdir -p "$tree"
  # shellcheck source=/dev/null
  source "$ROOT/scripts/productization/image/lib-amastan-source-archive.sh"
  mapfile -t paths < <(REPO_ROOT="$ROOT" amastan_source_archive_paths)
  # Compose as committed (HEAD), the same allowlist the image ships (git archive).
  git -C "$ROOT" archive --format=tar HEAD "${paths[@]}" | tar -x -C "$tree"
  # Per-service secrets files (W2-K2) are not in the archive: stack-prepare writes them on an
  # appliance. This throwaway tree gets an empty file for every one the compose files name, so
  # the render below works; the list is read from the compose files, not kept here.
  mkdir -p "$tree/secrets"
  while IFS= read -r sf; do
    [[ -n $sf ]] && : >"$tree/$sf"
  done < <(grep -rhoE 'secrets/[A-Za-z0-9._-]+\.env' "$tree"/docker-compose*.yml "$tree"/compose 2>/dev/null | sort -u)
  gob="$work/goblin"; mkdir -p "$gob/fw"
  for f in appliance.env tls.crt tls.key turn.secret; do : >"$gob/$f"; done
  env_file="$work/compose.env"
  {
    cat "$tree/config/sku/community.env"; echo
    printf 'ADMIN_PASSWORD_HASH=x\nAMASTAN_PRODUCT_IMAGE_TAG=x\n'
    printf 'GOBLIN_ENV_FILE=%s\nGOBLIN_TLS_CERT_HOST=%s\nGOBLIN_TLS_KEY_HOST=%s\nGOBLIN_TURN_SECRET_FILE_HOST=%s\nGOBLIN_FIREWALL_HOST_DIR_HOST=%s\n' \
      "$gob/appliance.env" "$gob/tls.crt" "$gob/tls.key" "$gob/turn.secret" "$gob/fw"
    printf 'GOBLIN_INSTANCE_ID=goblin-appliance-01\nGOBLIN_SESSION_IP_RANGE=172.30.0.128/25\nGOBLIN_DOCKER_GID=999\n'
    printf 'GOBLIN_HOP_CONTROL_IP=172.31.1.2\nGOBLIN_HOP_PROXY_IP=172.31.1.3\nGOBLIN_PROXY_IP=172.30.0.2\nGOBLIN_CONTROL_SESSIONS_IP=172.30.0.3\n'
    # Last, so nothing above can override the fixture addresses.
    printf 'SWG_MGMT_IP=10.0.2.15\nSWG_DATA_IP=10.0.3.15\n'
  } >"$env_file"
  cp "$env_file" "$tree/.env"
  # W1-D review P4-1: render a second time with an Admin UI host name, so a fetching URL built
  # from ${SWG_ADMIN_FQDN} (which resolves to the management address) is caught too.
  FQDN=admin.fixture.test
  for fq in "" "$FQDN"; do
  { grep -v '^SWG_ADMIN_FQDN=' "$env_file"; [[ -z $fq ]] || printf 'SWG_ADMIN_FQDN=%s\n' "$fq"; } >"$work/compose-fq.env"
  cp "$work/compose-fq.env" "$tree/.env"
  for scheme in http https; do
    for pack in lite community; do
      argv=$(cd "$tree" && ADMIN_UI_SCHEME=$scheme AMASTAN_COMMUNITY_SKU_FILE="$tree/config/sku/community.env" \
        AMASTAN_COMMUNITY_PACK=$pack bash -c 'source scripts/release/lib-community-compose.sh && amastan_community_compose_argv' 2>/dev/null) \
        || { bad "[$scheme/$pack] product compose argv failed"; continue; }
      # shellcheck disable=SC2086
      if ! (cd "$tree" && ADMIN_UI_SCHEME=$scheme SWG_ADMIN_FQDN=$fq $argv --env-file "$work/compose-fq.env" config --format json 2>"$work/cerr") >"$work/c.json"; then
        bad "[$scheme/$pack] docker compose config: $(grep -v 'is not set' "$work/cerr" | head -2)"; continue
      fi
      bash "$FW" ports --scheme "$scheme" >"$work/table.txt"
      if out=$(python3 - "$work/c.json" "$work/table.txt" "$fq" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
fqdn = sys.argv[3] if len(sys.argv) > 3 else ""
roles = {"10.0.2.15": "mgmt", "10.0.3.15": "data"}
errs, notes = [], []
published = set()
for name, svc in sorted((doc.get("services") or {}).items()):
    if svc.get("network_mode") == "host":
        errs.append(f"{name}: network_mode host (bypasses DOCKER-USER, would meet INPUT DROP)")
    for p in svc.get("ports") or []:
        hip = p.get("host_ip") or ""
        if hip.startswith("127."):
            continue
        if hip not in roles:
            errs.append(f"{name}: port {p.get('published')}/{p.get('protocol')} on host_ip '{hip}' (not loopback, not a plane address)")
            continue
        if not p.get("published"):
            continue
        published.add((roles[hip], p.get("protocol") or "tcp", int(p["published"])))
allow, deny = set(), set()
for line in open(sys.argv[2]):
    kind, role, proto, port = line.split()
    lo, _, hi = port.partition(":")
    for n in range(int(lo), int(hi or lo) + 1):
        (allow if kind == "allow" else deny).add((role, proto, n))
fmt = lambda s: ", ".join(f"{r} {p}/{n}" for r, p, n in sorted(s))
if published - allow - deny:
    errs.append("published by compose but not in the firewall table: " + fmt(published - allow - deny))
if allow - published:
    errs.append("allowed by the firewall table but not published by compose: " + fmt(allow - published))
if allow & deny:
    errs.append("both allowed and denied: " + fmt(allow & deny))
if deny - published:
    # W1-D fix round 5: table and compose must agree both ways; a stale deny entry fails.
    errs.append("deny entry no longer published by compose (remove it from DENY_TABLE): " + fmt(deny - published))
if ("mgmt", "tcp", 9090) in published:
    errs.append("Prometheus 9090 is published on the management address again (W1-C moved it to loopback)")
# D3: container code that would call the appliance's own LAN addresses. Values naming a plane
# address as a URL host are allowed only where nothing fetches them (issuer claim, redirect
# origins, links); the sidecar fetches JWKS from keycloak:8080 on the compose network.
# APPEAL_BASE_URL (W2 appeal fix): the data address on an appliance; the sidecar only writes it into
# the block page form, compares Origin/Referer with it and names the licence gateway after its host
# (sidecar/app/block_page.py, warn_proceed.py, appeal_tokens.py, appeals.py, licensing/guard.py);
# no container fetches it. A staff browser posts to it through the proxy.
NON_FETCHING = {"OIDC_ISSUER_URL", "KC_HOSTNAME", "ADMIN_UI_ORIGIN", "GF_SERVER_ROOT_URL", "APPEAL_BASE_URL"}
for name, svc in sorted((doc.get("services") or {}).items()):
    env = svc.get("environment") or {}
    for k, v in env.items():
        v = str(v or "")
        hosts = list(roles) + ([fqdn] if fqdn else [])
        if any(f"://{h}" in v for h in hosts) and k not in NON_FETCHING:
            errs.append(f"{name}: {k}={v} calls a plane address from a container (classify it, then allow it in AMASTAN-FWD/IN)")
    jwks = env.get("OIDC_JWKS_URL")
    if jwks is not None and not str(jwks).startswith("http://keycloak:8080/"):
        errs.append(f"{name}: OIDC_JWKS_URL={jwks} is not the in-network Keycloak")
for n in notes:
    print("NOTE: " + n)
for e in errs:
    print("ERR: " + e)
sys.exit(1 if errs else 0)
PY
); then
        pass "[$scheme/$pack${fq:+/fqdn}] compose-published LAN ports == firewall table; no container calls a plane address"
        [[ -z $out ]] || printf '%s\n' "$out"
      else
        bad "[$scheme/$pack${fq:+/fqdn}] compose vs table:"; printf '  %s\n' "$out"
      fi
    done
  done
  done
fi

# --- 3. apply / verify for real in a throwaway netns -------------------------------------------
if ! unshare -rn true 2>/dev/null; then
  bad "unshare -rn unavailable: cannot run apply/verify in an isolated namespace"
else
  cat >"$work/netns.sh" <<'EOF'
#!/usr/bin/env bash
# Runs inside `unshare -rn`: its own network stack and firewall; the host is untouched.
set -euo pipefail
FW=$1 work=$2 layout=$3
ok() { printf 'PASS: [%s] %s\n' "$layout" "$*"; }
ko() { printf 'FAIL: [%s] %s\n' "$layout" "$*"; rc=1; }
rc=0
ip link set lo up
ip link add ens3 type dummy; ip link set ens3 up; ip addr add 10.0.2.15/24 dev ens3
if [[ $layout == isolated ]]; then
  ip link add ens4 type dummy; ip link set ens4 up; ip addr add 10.0.3.15/24 dev ens4; data=10.0.3.15
else
  ip addr add 10.0.2.16/24 dev ens3; data=10.0.2.16
fi
printf "SWG_MGMT_IP='10.0.2.15'\nSWG_DATA_IP='%s'\nADMIN_UI_SCHEME='https'\n" "$data" >"$work/rt.env"
export AMASTAN_RUNTIME_ENV="$work/rt.env" AMASTAN_SETUP_DONE="$work/none" AMASTAN_HOST_FIREWALL_STATE_DIR="$work/st"
export AMASTAN_LAB_MARKER="$work/no-lab-marker"
mkdir -p "$work/egress"
export AMASTAN_MGMT_EGRESS_STATE="$work/egress/mgmt-egress.json"
# What Docker and Goblin leave in DOCKER-USER: Goblin's jump inserted at the top, Docker's RETURN last.
iptables -N DOCKER-USER; iptables -A DOCKER-USER -j RETURN
iptables -N GOBLIN-SESSIONS-FWD; iptables -I DOCKER-USER 1 -i goblin-sess0 -j GOBLIN-SESSIONS-FWD
iptables -A INPUT -p tcp --dport 7 -j ACCEPT   # someone else's INPUT rule: must survive
bash "$FW" apply >/dev/null || ko "apply failed"
iptables -S INPUT | grep -qx -- '-P INPUT DROP' && ok "iptables -S INPUT shows -P INPUT DROP" || ko "INPUT policy not DROP"
iptables -S INPUT | grep -qx -- '-A INPUT -j AMASTAN-IN' && ok "INPUT jumps to AMASTAN-IN" || ko "no INPUT jump"
iptables -S INPUT | grep -qx -- '-A INPUT -p tcp -m tcp --dport 7 -j ACCEPT' && ok "foreign INPUT rule untouched" || ko "foreign INPUT rule lost"
mapfile -t du < <(iptables -S DOCKER-USER | grep '^-A ')
[[ ${du[0]} == "-A DOCKER-USER -i goblin-sess0 -j GOBLIN-SESSIONS-FWD" && ${du[1]} =~ ^-A\ DOCKER-USER\ -m\ comment\ --comment\ amastan-fwd-[12]\ -j\ AMASTAN-FWD$ && ${du[2]} == "-A DOCKER-USER -j RETURN" && ${#du[@]} -eq 3 ]] \
  && ok "DOCKER-USER: Goblin jump, then AMASTAN-FWD, then RETURN" || ko "DOCKER-USER order: ${du[*]}"
ip6tables -S INPUT | grep -qx -- '-P INPUT DROP' && ok "ip6tables INPUT policy DROP" || ko "ip6tables INPUT policy not DROP"
bash "$FW" verify >/dev/null 2>&1 && ok "verify passes right after apply" || ko "verify failed after apply"
before=$(iptables -S; ip6tables -S)
bash "$FW" apply >/dev/null || ko "second apply failed"
[[ "$(iptables -S; ip6tables -S)" == "$before" ]] && ok "apply is idempotent (identical rules after a second apply)" || ko "second apply changed the rules"
# Goblin re-applies later (-I 1): ours must stay after it, still exactly once.
iptables -N GOBLIN-X-FWD; iptables -I DOCKER-USER 1 -i goblin-x -j GOBLIN-X-FWD
bash "$FW" verify >/dev/null 2>&1 && ok "Goblin re-inserting at the top keeps verify green" || ko "verify after Goblin re-insert"
# A misplaced jump (before Goblin) is moved, never duplicated.
iptables -I DOCKER-USER 1 -j AMASTAN-FWD
bash "$FW" verify >/dev/null 2>&1 && ko "verify missed a duplicated/misplaced DOCKER-USER jump" || ok "verify flags a misplaced DOCKER-USER jump"
bash "$FW" apply >/dev/null && [[ $(iptables -S DOCKER-USER | grep -c -- '-j AMASTAN-FWD$') -eq 1 ]] && bash "$FW" verify >/dev/null 2>&1 \
  && ok "apply repairs the jump placement" || ko "apply did not repair the placement"
# Drift: a deleted rule, a changed policy, an edited runtime env.
iptables -D AMASTAN-FWD -m conntrack --ctstate DNAT -j DROP
bash "$FW" verify >/dev/null 2>&1 && ko "verify missed a deleted rule" || ok "verify exits non-zero on a deleted rule"
bash "$FW" apply >/dev/null
iptables -P INPUT ACCEPT
bash "$FW" verify >/dev/null 2>&1 && ko "verify missed INPUT policy ACCEPT" || ok "verify exits non-zero on INPUT policy ACCEPT"
bash "$FW" apply >/dev/null
sed -i "s/ADMIN_UI_SCHEME='https'/ADMIN_UI_SCHEME='http'/" "$work/rt.env"
bash "$FW" verify >/dev/null 2>&1 && ko "verify missed a runtime env change" || ok "verify exits non-zero when the runtime env changed since apply"
# A rule set iptables-restore --test rejects leaves the loaded rules as they are.
snap=$(iptables -S)
mkdir -p "$work/badbin"
printf '#!/bin/sh\nfor a in "$@"; do [ "$a" = --test ] && { echo "injected --test failure" >&2; exit 2; }; done\nexec %s "$@"\n' "$(command -v iptables-restore)" >"$work/badbin/iptables-restore"
chmod +x "$work/badbin/iptables-restore"
if PATH="$work/badbin:$PATH" bash "$FW" apply >/dev/null 2>&1; then ko "apply succeeded although --test failed"
else [[ "$(iptables -S)" == "$snap" ]] && ok "failed --test: apply exits non-zero and the previous rules stay" || ko "rules changed after a failed --test"; fi
exit $rc
EOF
  for layout in isolated linked; do
    mkdir -p "$work/ns-$layout"
    if out=$("$MARK" unshare -rn bash "$work/netns.sh" "$FW" "$work/ns-$layout" "$layout" 2>&1); then
      printf '%s\n' "$out"
    else
      printf '%s\n' "$out"; bad "[$layout] netns apply/verify"
    fi
  done

# --- 3b. W1-D review P1: boot with a plane that is not there yet ------------------------------
# After Setup, at boot the data NIC has no address (no link): the baseline and the management
# plane load, the data plane stays closed; when the address appears, refresh opens it.
  cat >"$work/netns-boot.sh" <<'NETNS_BOOT'
#!/usr/bin/env bash
set -euo pipefail
FW=$1 work=$2
ok() { printf 'PASS: [boot] %s\n' "$*"; }
ko() { printf 'FAIL: [boot] %s\n' "$*"; rc=1; }
rc=0
ip link set lo up
ip link add ens3 type dummy; ip link set ens3 up; ip addr add 10.0.2.15/24 dev ens3
ip link add ens4 type dummy; ip link set ens4 up        # no address yet
printf "SWG_MGMT_IP='10.0.2.15'\nSWG_DATA_IP='10.0.3.15'\nADMIN_UI_SCHEME='https'\n" >"$work/rt.env"
: >"$work/setup.done"
export AMASTAN_RUNTIME_ENV="$work/rt.env" AMASTAN_SETUP_DONE="$work/setup.done" AMASTAN_HOST_FIREWALL_STATE_DIR="$work/st"
export AMASTAN_LAB_MARKER="$work/no-lab-marker"
mkdir -p "$work/egress"
export AMASTAN_MGMT_EGRESS_STATE="$work/egress/mgmt-egress.json"
# Before anything: no DOCKER-USER, INPUT ACCEPT (a fresh kernel). The unit runs this.
code=0; bash "$FW" apply --boot >/dev/null 2>"$work/err" || code=$?
[[ $code -eq 3 ]] && ok "apply --boot with the data address missing: exit 3 (loaded, data plane waiting)" || ko "apply --boot exit $code: $(cat "$work/err")"
grep -q 'WAITING: data plane closed' "$work/err" && ok "the journal line names the waiting plane" || ko "no WAITING line"
iptables -S INPUT | grep -qx -- '-P INPUT DROP' && ok "INPUT policy DROP although a plane is missing (fail closed)" || ko "INPUT not DROP"
iptables -S DOCKER-USER | grep -qE -- '^-A DOCKER-USER -m comment --comment amastan-fwd-[12] -j AMASTAN-FWD$' && ok "DOCKER-USER created before Docker, jumps to AMASTAN-FWD (tagged jump)" || ko "no DOCKER-USER jump"
iptables -S AMASTAN-FWD | grep -qx -- '-A AMASTAN-FWD -m conntrack --ctstate DNAT -j DROP' && ok "baseline drops every Docker-published port" || ko "no DNAT drop"
iptables -S AMASTAN-IN | grep -q -- '--dport 22' && ok "management plane (SSH) loaded" || ko "management plane missing"
iptables -S AMASTAN-FWD | grep -q -- '--ctorigdst 10.0.3.15' && ko "data plane opened without its address" || ok "data plane closed"
bash "$FW" verify --baseline >/dev/null 2>&1 && ok "verify --baseline passes (Docker and the stack may start)" || ko "verify --baseline failed"
code=0; bash "$FW" verify >/dev/null 2>"$work/err" || code=$?
[[ $code -eq 1 ]] && grep -q 'WAITING: data plane closed' "$work/err" && ok "verify fails visibly while a plane waits" || ko "verify exit $code: $(cat "$work/err")"
code=0; bash "$FW" refresh >/dev/null 2>&1 || code=$?
[[ $code -eq 3 ]] && ok "refresh with nothing changed: still waiting, nothing reloaded" || ko "refresh exit $code"
ip addr add 10.0.3.15/24 dev ens4                       # the link comes up, networkd adds the address
code=0; bash "$FW" refresh >"$work/out" 2>&1 || code=$?
[[ $code -eq 0 ]] && grep -q 'loading again' "$work/out" && ok "refresh opens the data plane once its address appears" || ko "refresh exit $code: $(cat "$work/out")"
iptables -S AMASTAN-FWD | grep -q -- '--ctorigdst 10.0.3.15 --ctorigdstport 443' && ok "data plane allows loaded" || ko "data plane allows missing"
bash "$FW" verify >/dev/null 2>&1 && ok "verify passes once both planes are up" || ko "verify failed after refresh"
# W1-D re-review N3: the timer's refresh repairs live drift, not only a changed render.
iptables -F AMASTAN-FWD
code=0; bash "$FW" refresh >"$work/out" 2>&1 || code=$?
[[ $code -eq 0 ]] && grep -q 'REPAIR' "$work/out" && bash "$FW" verify >/dev/null 2>&1 && ok "refresh repairs a flushed AMASTAN-FWD (Docker flush)" || ko "flushed AMASTAN-FWD not repaired: exit $code $(cat "$work/out")"
iptables -P INPUT ACCEPT
bash "$FW" refresh >/dev/null 2>&1; bash "$FW" verify >/dev/null 2>&1 && iptables -S INPUT | grep -qx -- '-P INPUT DROP' && ok "refresh repairs INPUT policy ACCEPT" || ko "INPUT ACCEPT not repaired"
iptables -S DOCKER-USER | grep -E -- '-j AMASTAN-FWD$' | sed 's/^-A /-D /' | while read -r l; do iptables $l; done
bash "$FW" refresh >/dev/null 2>&1; bash "$FW" verify >/dev/null 2>&1 && ok "refresh repairs a lost DOCKER-USER jump" || ko "lost DOCKER-USER jump not repaired"
mkdir -p "$work/badbin"
printf '#!/bin/sh\necho "injected restore failure" >&2; exit 2\n' >"$work/badbin/iptables-restore"; chmod +x "$work/badbin/iptables-restore"
iptables -F AMASTAN-FWD
code=0; PATH="$work/badbin:$PATH" bash "$FW" refresh >/dev/null 2>&1 || code=$?
[[ $code -eq 1 ]] && ! bash "$FW" verify >/dev/null 2>&1 && ok "a repair that fails exits 1 and verify stays failed (visible)" || ko "failed repair: refresh exit $code"
bash "$FW" refresh >/dev/null 2>&1
# W1-D re-review N4: misplaced jumps are removed by rule spec (tagged), never by index.
iptables -I DOCKER-USER 1 -j AMASTAN-FWD
bash "$FW" apply --boot >/dev/null 2>&1 || true
[[ $(iptables -S DOCKER-USER | grep -c -- '-j AMASTAN-FWD$') -eq 1 ]] && bash "$FW" verify >/dev/null 2>&1 && ok "a misplaced untagged jump is replaced by one tagged jump" || ko "jump repair: $(iptables -S DOCKER-USER | tr '\n' ' ')"
# W1-D re-review N1: --keep-mgmt-open (gate and Admin UI paths) refuses a result that closes
# the management plane, before loading anything. Without it (Setup console) it loads.
snap=$(iptables -S)
sed -i "s/^SWG_MGMT_IP=.*/SWG_MGMT_IP='10.0.2.99'/" "$work/rt.env"
code=0; bash "$FW" apply --keep-mgmt-open >/dev/null 2>"$work/err" || code=$?
[[ $code -eq 4 ]] && grep -q 'management plane would close' "$work/err" \
  && grep -q 'support menu' "$work/err" && grep -q 'change-mgmt-address' "$work/err" \
  && ok "--keep-mgmt-open refuses closing the management plane (exit 4, names support menu)" \
  || ko "guard: exit $code $(cat "$work/err")"
[[ "$(iptables -S)" == "$snap" ]] && ok "refused re-apply leaves the loaded rules untouched" || ko "rules changed after a refusal"
printf "SWG_MGMT_IP='10.0.2.15'\nSWG_DATA_IP='10.0.3.99'\nADMIN_UI_SCHEME='https'\n" >"$work/rt.env"
code=0; bash "$FW" apply --keep-mgmt-open >/dev/null 2>&1 || code=$?
[[ $code -eq 3 ]] && ok "--keep-mgmt-open still lets the data plane wait (exit 3)" || ko "data change under the guard: exit $code"
printf "SWG_MGMT_IP='10.0.2.99'\nSWG_DATA_IP='10.0.3.15'\nADMIN_UI_SCHEME='https'\n" >"$work/rt.env"
code=0; bash "$FW" apply >/dev/null 2>&1 || code=$?
[[ $code -eq 3 ]] && ! iptables -S AMASTAN-IN | grep -q -- '--dport 22' && ok "without the guard (Setup console) the waiting management plane is loaded and reported" || ko "unguarded: exit $code"
code=0; bash "$FW" apply --keep-mgmt-open >/dev/null 2>&1 || code=$?
[[ $code -eq 3 ]] && ok "--keep-mgmt-open does not block when management was already waiting" || ko "already waiting: exit $code"
printf "SWG_MGMT_IP='10.0.2.15'\nSWG_DATA_IP='10.0.3.15'\nADMIN_UI_SCHEME='https'\n" >"$work/rt.env"
bash "$FW" apply >/dev/null 2>&1
ip link set ens4 down                                   # link lost again
code=0; bash "$FW" refresh >/dev/null 2>&1 || code=$?
[[ $code -eq 3 ]] && ! iptables -S AMASTAN-FWD | grep -q -- '--ctorigdst 10.0.3.15' && ok "link down: refresh closes the data plane again" || ko "link down: exit $code"
iptables -S AMASTAN-IN | grep -q -- '--dport 22' && ok "link down on data: management plane untouched" || ko "management plane lost"
# Invalid runtime env (same address twice): baseline only, both planes closed, exit 2.
printf "SWG_MGMT_IP='10.0.2.15'\nSWG_DATA_IP='10.0.2.15'\n" >"$work/rt.env"
code=0; bash "$FW" apply --boot >/dev/null 2>&1 || code=$?
[[ $code -eq 2 ]] && iptables -S INPUT | grep -qx -- '-P INPUT DROP' && ! iptables -S AMASTAN-IN | grep -q -- '--dport 22' \
  && ok "invalid env: exit 2, baseline only, both planes closed" || ko "invalid env: exit $code"
# verify --baseline fails when the baseline is gone (Docker and the stack must then refuse).
iptables -D AMASTAN-FWD -m conntrack --ctstate DNAT -j DROP
bash "$FW" verify --baseline >/dev/null 2>&1 && ko "verify --baseline missed a missing DNAT drop" || ok "verify --baseline fails without the DNAT drop"
iptables -P INPUT ACCEPT
bash "$FW" verify --baseline >/dev/null 2>&1 && ko "verify --baseline missed INPUT ACCEPT" || ok "verify --baseline fails on INPUT ACCEPT"
exit $rc
NETNS_BOOT
  mkdir -p "$work/ns-boot"
  if out=$("$MARK" unshare -rn bash "$work/netns-boot.sh" "$FW" "$work/ns-boot" 2>&1); then printf '%s\n' "$out"
  else printf '%s\n' "$out"; bad "[boot] netns boot fallback"; fi

# --- 3c. W1-D review P3-4: packets, not rule text ---------------------------------------------
# The appliance namespace has a management NIC (veth to a management PC), a data NIC (veth to a
# data PC that also routes the management address via the data NIC: the weak-host attempt) and a
# "container" behind DNAT as Docker publishes ports. Every check sends a real TCP connection.
  cat >"$work/netns-packets.sh" <<'NETNS_PKT'
#!/usr/bin/env bash
set -euo pipefail
FW=$1 work=$2
ok() { printf 'PASS: [packets] %s\n' "$*"; }
ko() { printf 'FAIL: [packets] %s\n' "$*"; rc=1; }
rc=0
mount -t tmpfs tmpfs /run                               # private: ip netns needs /run/netns
nsx() { local ns=$1; shift; nsenter --net="/run/netns/$ns" "$@"; }
ip link set lo up
for ns in lanm land ctr; do ip netns add "$ns"; nsx "$ns" ip link set lo up; done
pair() { # appliance-if appliance-ip ns ns-if ns-ip
  ip link add "$1" type veth peer name "$4"; ip link set "$4" netns "$3"
  ip addr add "$2/24" dev "$1"; ip link set "$1" up
  nsx "$3" ip addr add "$5/24" dev "$4"; nsx "$3" ip link set "$4" up
}
pair ens3 10.0.2.15 lanm m0 10.0.2.100
pair ens4 10.0.3.15 land d0 10.0.3.100
pair dkr0 10.99.0.1 ctr c0 10.99.0.2
nsx lanm ip route add default via 10.0.2.15
nsx land ip route add 10.0.2.15/32 via 10.0.3.15      # weak host: management address via the data NIC
nsx land ip route add default via 10.0.3.15
nsx ctr ip route add default via 10.99.0.1
sysctl -qw net.ipv4.ip_forward=1
# Docker, emulated: DNAT for the published ports, FORWARD -> DOCKER-USER, then accept.
for spec in "10.0.2.15 8080" "10.0.2.15 8443" "10.0.2.15 9090" "10.0.3.15 443" "10.0.3.15 8010"; do
  read -r a p <<<"$spec"
  iptables -t nat -A PREROUTING -d "$a" -p tcp --dport "$p" -j DNAT --to-destination "10.99.0.2:$p"
done
iptables -N DOCKER-USER 2>/dev/null || true
iptables -A FORWARD -j DOCKER-USER; iptables -A FORWARD -j ACCEPT
# Listeners: the "container" on the published ports, "sshd" on the appliance on every address.
cat >"$work/listen.py" <<'PYL'
import socket, sys, threading
def serve(host, port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((host, port)); s.listen(16)
    while True:
        c, _ = s.accept()
        def echo(c=c):
            with c:
                c.sendall(b"ok\n")
                while (d := c.recv(64)):
                    c.sendall(d)
        threading.Thread(target=echo, daemon=True).start()
for spec in sys.argv[1:]:
    h, p = spec.rsplit(":", 1)
    threading.Thread(target=serve, args=(h, int(p)), daemon=True).start()
threading.Event().wait()
PYL
# QA P3-3: start the listeners directly (nsenter execs python, so $! is the listener, not a
# subshell around a function) and never on the $(...) pipe, or the test hangs after RESULT.
nsenter --net=/run/netns/ctr python3 "$work/listen.py" 0.0.0.0:8080 0.0.0.0:8443 0.0.0.0:9090 0.0.0.0:443 0.0.0.0:8010 >/dev/null 2>&1 </dev/null &
L1=$!
python3 "$work/listen.py" 0.0.0.0:22 >/dev/null 2>&1 </dev/null &
L2=$!
trap 'kill "$L1" "$L2" 2>/dev/null || true' EXIT
sleep 0.5
reach() { # ns host port -> 0 when a TCP session opens and the service greets
  nsx "$1" python3 -c '
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 1.0); s.settimeout(1.0)
    sys.exit(0 if s.recv(3) == b"ok\n" else 1)
except OSError:
    sys.exit(1)' "$2" "$3"
}
expect() { # open|closed ns host port what
  if reach "$2" "$3" "$4"; then got=open; else got=closed; fi
  [[ $got == "$1" ]] && ok "$5: $1" || ko "$5: $got, want $1"
}
export AMASTAN_RUNTIME_ENV="$work/rt.env" AMASTAN_SETUP_DONE="$work/setup.done" AMASTAN_HOST_FIREWALL_STATE_DIR="$work/st"
export AMASTAN_LAB_MARKER="$work/no-lab-marker"
mkdir -p "$work/egress"
export AMASTAN_MGMT_EGRESS_STATE="$work/egress/mgmt-egress.json"
expect open lanm 10.0.2.15 8080 "control: without any firewall the published port answers"
# 1. Baseline only (before Setup): nothing published answers, SSH neither.
: >"$work/rt.env"; rm -f "$work/setup.done"
bash "$FW" apply --boot >/dev/null
expect closed lanm 10.0.2.15 8080 "baseline: management PC to Admin UI 8080"
expect closed land 10.0.3.15 443 "baseline: data PC to proxy 443"
expect closed lanm 10.0.2.15 22 "baseline: management PC to SSH"
# 2. After Setup, isolated: both planes.
printf "SWG_MGMT_IP='10.0.2.15'\nSWG_DATA_IP='10.0.3.15'\nADMIN_UI_SCHEME='https'\n" >"$work/rt.env"; : >"$work/setup.done"
bash "$FW" apply >/dev/null
expect open   lanm 10.0.2.15 8080 "management PC to Admin UI 8080"
expect open   lanm 10.0.2.15 8443 "management PC to Admin UI 8443"
expect open   lanm 10.0.2.15 22   "management PC to SSH 22"
expect closed lanm 10.0.2.15 9090 "management PC to Prometheus 9090 (not in the table: closed even if published)"
expect open   land 10.0.3.15 443  "data PC to proxy 443"
expect open   land 10.0.3.15 8010 "data PC to enrolment 8010"
expect closed land 10.0.2.15 8080 "data PC to management 8080 via the data NIC (weak host)"
expect closed land 10.0.2.15 8443 "data PC to management 8443 via the data NIC (weak host)"
expect closed land 10.0.2.15 22   "data PC to management SSH via the data NIC (weak host)"
expect closed land 10.0.2.15 9090 "data PC to management 9090 via the data NIC"
expect closed land 10.0.3.15 22   "data PC to SSH on the data address"
expect closed lanm 10.0.3.15 443  "management PC to the data address via the management NIC"
expect closed ctr  10.0.2.15 8080 "container to the management address (hairpin)"
expect closed ctr  10.0.3.15 443  "container to the data address (hairpin)"
# 3. A re-apply with a different rule set does not cut an open SSH session (review P2-2).
nsx lanm python3 -c '
import socket, sys, time
s = socket.create_connection(("10.0.2.15", 22), 1.0); s.settimeout(5); assert s.recv(3) == b"ok\n"
open(sys.argv[1], "w").write("up\n"); time.sleep(3); s.sendall(b"still\n")
sys.exit(0 if s.recv(16).startswith(b"still") else 1)' "$work/session.up" &
sess=$!
for _ in $(seq 20); do [[ -e $work/session.up ]] && break; sleep 0.1; done
sed -i "s/ADMIN_UI_SCHEME='https'/ADMIN_UI_SCHEME='http'/" "$work/rt.env"
bash "$FW" apply >/dev/null
wait "$sess" && ok "SSH session opened before a re-apply still carries data after it" || ko "re-apply cut the SSH session"
expect closed lanm 10.0.2.15 8443 "after the re-apply (http): management 8443 closed"
# 4. The data NIC loses its link: the data plane closes, management stays open.
ip link set ens4 down
bash "$FW" refresh >/dev/null 2>&1 || true
expect open lanm 10.0.2.15 8080 "data link down: management plane still open"
ip link set ens4 up
bash "$FW" refresh >/dev/null 2>&1 || true
expect open land 10.0.3.15 443 "data link back: refresh opens the data plane again"
exit $rc
NETNS_PKT
  mkdir -p "$work/ns-pkt"
  if out=$("$MARK" unshare -rnm bash "$work/netns-packets.sh" "$FW" "$work/ns-pkt" 2>&1); then printf '%s\n' "$out"
  else printf '%s\n' "$out"; bad "[packets] netns packet checks"; fi
fi

if [[ $fail -ne 0 ]]; then echo "RESULT: FAIL"; exit 1; fi
echo "RESULT: PASS"
