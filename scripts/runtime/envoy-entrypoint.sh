#!/usr/bin/env bash
set -euo pipefail

CONFIG=""
if [[ "${1:-}" == "--check-only" ]]; then
  CONFIG="${2:-}"
else
  if [[ "${1:-}" == "envoy" ]]; then
    shift
  fi
  for ((i = 1; i < $#; i++)); do
    if [[ "${!i}" == "-c" ]]; then
      next=$((i + 1))
      CONFIG="${!next:-}"
      break
    fi
  done
fi

refuse() { echo "ERROR: refusing to start Envoy: $*" >&2; exit 1; }

if [[ -z "$CONFIG" || ! -f "$CONFIG" || ! -s "$CONFIG" ]]; then
  echo "ERROR: generated Envoy config is missing or empty: ${CONFIG:-<unset>}" >&2
  exit 1
fi
# Review P2-2: the renderer could not build the proxy guard; only Envoy stays down, with the reason.
if grep -Fq '__AMASTAN_PROXY_GUARD_REFUSED__' "$CONFIG"; then
  echo "ERROR: proxy guard refused: Envoy (the data-plane proxy) does not start. $(sed -n 's/^# reason: //p' "$CONFIG" | head -n1)" >&2
  echo "ERROR: fix it in /opt/amastan/.env (SWG_PROXY_DNS_RESOLVERS, an IPv4 DNS server) or in Setup, then restart the stack" >&2
  exit 1
fi
if grep -Fq -e '__AMASTAN_WASM_PLUGIN_CONFIG__' -e '__AMASTAN_PROXY_DNS_RESOLVERS__' \
  -e '__AMASTAN_PROXY_DEST_GUARD' -e '__AMASTAN_ENVOY_ADMIN_READONLY' -e '__AMASTAN_PROXY_EGRESS_MARK__' \
  -e '__AMASTAN_LUA_FILE_SCAN__' -e '__PR15_' "$CONFIG"; then
  echo "ERROR: refusing to start Envoy with an unrendered template: $CONFIG" >&2
  exit 1
fi
# F-001: Docker's embedded DNS resolves container names; the forward proxy must never use it.
if grep -Fq '127.0.0.11' "$CONFIG"; then
  echo "ERROR: refusing to start Envoy: $CONFIG names Docker's DNS (127.0.0.11); re-render it (render-envoy-configs.py)" >&2
  exit 1
fi

if grep -Fq '__AMASTAN_AI_GUARD_' "$CONFIG"; then
  echo "ERROR: refusing to start Envoy with an unrendered AI guard placeholder: $CONFIG" >&2
  exit 1
fi

# W1-F: every dynamic forward proxy cluster carries the egress mark (SO_MARK, pre-bind) the rules below
# reject, and nothing else carries it, plus IP_BIND_ADDRESS_NO_PORT beside it (review P1-1: without it the
# bind caps the proxy at its ephemeral-port range). The same check as proxy_dest_guard.egress_mark_problems
# (awk: the Envoy image has no Python). A DFP cluster without the mark would bypass the rules: fail closed.
EGRESS_MARK=0x46303031
mark_problems=$(awk -v want="$((EGRESS_MARK))" '
  function ind(s) { match(s, /^ */); return RLENGTH }
  function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
  function sig(s) { s = trim(s); return s != "" && substr(s, 1, 1) != "#" }
  { L[NR] = $0 }
  END {
    re = "^[ \t]*- [{] description: amastan-proxy-egress-mark, level: [0-9]+, name: [0-9]+, int_value: [0-9]+, state: STATE_PREBIND [}][ \t]*$"
    good = "- { description: amastan-proxy-egress-mark, level: 1, name: 36, int_value: " want ", state: STATE_PREBIND }"
    nre = "^[ \t]*- [{] description: amastan-proxy-egress-bind-no-port, "
    ngood = "- { description: amastan-proxy-egress-bind-no-port, level: 0, name: 24, int_value: 1, state: STATE_PREBIND }"
    n = 0
    for (i = 1; i <= NR; i++) {
      if (!sig(L[i]) || L[i] !~ /(^|[^A-Za-z0-9_.])envoy\.clusters\.dynamic_forward_proxy([^A-Za-z0-9_.]|$)/) continue
      n++; st = 0; cur = ind(L[i])
      for (k = i - 1; k >= 1; k--)
        if (sig(L[k]) && ind(L[k]) < cur) { cur = ind(L[k]); if (trim(L[k]) ~ /^- /) { st = k; break } }
      if (!st) { print "line " i ": a dynamic forward proxy cluster outside a cluster list item"; continue }
      for (e = st + 1; e <= NR; e++) if (sig(L[e]) && ind(L[e]) <= ind(L[st])) break
      binds = 0; marks = 0; ok = 0; b = 0; g = 0; nps = 0; nok = 0; np = 0
      for (k = st; k < e; k++) {
        if (trim(L[k]) == "upstream_bind_config:" && ind(L[k]) == ind(L[st]) + 2) { binds++; b = k }
        if (L[k] ~ re) { marks++; inside[k] = 1; if (trim(L[k]) == good) { ok++; g = k } }
        if (L[k] ~ nre) { nps++; if (trim(L[k]) == ngood) { nok++; np = k } }
      }
      if (binds != 1 || marks != 1 || ok != 1 || b > g)
        print "cluster " substr(trim(L[st]), 3) " (line " st "): a dynamic forward proxy cluster without exactly one egress mark (SO_MARK " want ", pre-bind, in upstream_bind_config)"
      if (nps != 1 || nok != 1 || !b || b > np)
        print "cluster " substr(trim(L[st]), 3) " (line " st "): the egress mark without exactly one IP_BIND_ADDRESS_NO_PORT option beside it (the bind would cap the proxy at its port range)"
    }
    for (k = 1; k <= NR; k++)
      if (L[k] ~ re && !(k in inside)) print "line " k ": the egress mark outside a dynamic forward proxy cluster (a static cluster must stay unmarked)"
    if (!n) print "no dynamic forward proxy cluster"
  }' "$CONFIG") || refuse "cannot check the egress mark in $CONFIG"
[[ -z $mark_problems ]] || refuse "$CONFIG: egress mark (F-001): ${mark_problems//$'\n'/; }; re-render it (render-envoy-configs.py)"

if [[ "${1:-}" == "--check-only" ]]; then
  envoy --mode validate -c "$CONFIG"
  exit
fi

# W2-K2: SDS leaf + the three certs/envoy files must exist and be readable before Envoy
# starts. Without the SDS file, https_listener (path_config_source) stays warming forever
# with no useful error. --check-only (config validate only) skips this on purpose.
require_envoy_tls_inputs() {
  local sds=${AMASTAN_ENVOY_SDS_LEAF:-/etc/envoy/sds/leaf.yaml}
  local certs=${AMASTAN_ENVOY_CERTS_DIR:-/etc/envoy/certs}
  local f
  for f in "$sds" "$certs/server.crt" "$certs/server.key" "$certs/ca.crt"; do
    if [[ ! -e $f ]]; then
      refuse "missing Envoy TLS input: $f"
    fi
    if [[ ! -f $f || ! -r $f ]]; then
      refuse "Envoy TLS input not readable: $f"
    fi
  done
}
# Called last, just before Envoy runs: the proxy-guard refusals above come first (they are the
# security checks and their messages must not be hidden by this one).

# Review P2-3: the deny list covers 172.16.0.0/12, where Docker usually puts swg-network. Docker may
# allocate it elsewhere (192.168.x when the 172 pools are used up, or any default-address-pools), and
# then every service on it would be reachable through the proxy. Refuse to start when a network this
# container is attached to (its connected IPv4 routes) is not inside a resolved-address deny prefix of
# this config. Not in --check-only: that validates a file, not this container's networks.
# W6R (founder ruling 2026-12-20): the one way past it is the operator's AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS
# (compose passes it from the stack .env, empty by default): comma-separated IPv4 subnets, each read as
# Python's ipaddress.ip_network reads it strictly (no host bits, no leading zeros; prefix 1-32), matched
# exactly. A malformed entry refuses the start. Only an attached route can be accepted, and it stays in the
# nftables internal4 set below (denied at connect time). Not the e2e knob, not the intranet allowlist.
# On a release image the customer cannot set it (W6R-ENVOY-REACH): in a support window Amastan support runs the
# break-glass action envoy-accept-subnets (appliance-cli/internal/support: runtime-set's rules into runtime.env,
# then a stack restart), and new images keep Docker's networks inside 172.16.0.0/12 (default-address-pools,
# packaging/image/scripts/00-install-docker.sh). In a lab or dev checkout: the stack .env, or the SSH gate's
# runtime-set. This container cannot tell the two apart, so a refusal names both, release image first.
route_file=${AMASTAN_ENVOY_ROUTE_FILE:-/proc/net/route}
mapfile -t denied < <(sed -n 's/.*upstream_ip: { address_prefix: "\([0-9.]*\)", prefix_len: \([0-9]*\) }.*/\1 \2/p' "$CONFIG" | sort -u)
((${#denied[@]})) || refuse "$CONFIG has no resolved-address deny rules (proxy guard missing)"
[[ -r $route_file ]] && (($(wc -l <"$route_file") > 1)) || refuse "cannot read this container's routes ($route_file)"
ip2int() { local IFS=.; set -- $1; echo $((($1 << 24) | ($2 << 16) | ($3 << 8) | $4)); }
le2int() { local h=$1; echo $((0x${h:6:2} << 24 | 0x${h:4:2} << 16 | 0x${h:2:2} << 8 | 0x${h:0:2})); }
int2ip() { echo "$(($1 >> 24 & 255)).$(($1 >> 16 & 255)).$(($1 >> 8 & 255)).$(($1 & 255))"; }
read -r -a exempt <<<"${AMASTAN_E2E_UNGUARDED_SUBNETS:-}"   # e2e harnesses only; never set by compose
ACCEPT_KEY=AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS
# The same bounds as runtime-set (appliance-cli/internal/priv EnvoyAcceptMaxSubnets, EnvoyAcceptMaxLength).
ACCEPT_MAX_SUBNETS=16 ACCEPT_MAX_LENGTH=320
accept_howto() {   # $1: the value to set (the whole list: it replaces the previous one)
  echo "on a release image, open a support window on the appliance console (Support) so Amastan support can set it to '$1' (new images keep Docker's networks inside 172.16.0.0/12, so a new install should not hit this); in a lab or dev checkout set $ACCEPT_KEY=$1 in the stack .env and restart the stack, or use the SSH gate's 'runtime-set $ACCEPT_KEY=$1' and restart the appliance"
}
accept_raw=${AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS:-}
accept_bad() {
  refuse "$ACCEPT_KEY has $1, which is not an IPv4 subnet in CIDR form (like 192.168.16.0/20; comma-separated, no host bits, no leading zeros, prefix 1-32). Correct or clear it: $(accept_howto '<exact subnets, or nothing to clear it>')"
}
accepted=()
# ASCII only, whatever the locale: in a UTF-8 locale [:space:] and [:blank:] also take U+3000, and [0-9] U+0660 (so digits are spelled out).
accept_blank=$' \t' accept_nonblank_re=$'[^ \t\n\r\v\f]' accept_chars_re=$'^[0123456789./, \t]*$'
if [[ $accept_raw =~ $accept_nonblank_re ]]; then
  ((${#accept_raw} <= ACCEPT_MAX_LENGTH)) ||
    refuse "$ACCEPT_KEY is ${#accept_raw} characters long; at most $ACCEPT_MAX_LENGTH characters are allowed. Correct or clear it: $(accept_howto '<exact subnets, or nothing to clear it>')"
  [[ $accept_raw =~ $accept_chars_re ]] || accept_bad "'${accept_raw//[^[:print:]]/?}'"
  rest=$accept_raw
  while :; do
    item=${rest%%,*}
    item="${item#"${item%%[!$accept_blank]*}"}"
    item="${item%"${item##*[!$accept_blank]}"}"
    [[ -n $item ]] || accept_bad "an empty entry (two commas, or one at the start or the end)"
    [[ $item =~ ^(0|[123456789][0123456789]{0,2})\.(0|[123456789][0123456789]{0,2})\.(0|[123456789][0123456789]{0,2})\.(0|[123456789][0123456789]{0,2})/([123456789]|[12][0123456789]|3[012])$ ]] ||
      accept_bad "'$item'"
    for o in 1 2 3 4; do ((BASH_REMATCH[o] <= 255)) || accept_bad "'$item'"; done
    a=$(ip2int "${item%/*}") l=${item#*/}
    am=$(((0xFFFFFFFF << (32 - l)) & 0xFFFFFFFF))
    if ((a & ~am & 0xFFFFFFFF)); then
      refuse "$ACCEPT_KEY has '$item', which has host bits set (its network is $(int2ip $((a & am)))/$l). Name each subnet exactly as the refusal printed it: $(accept_howto '<exact subnets>')"
    fi
    accepted+=("$item")
    [[ $rest == *,* ]] || break
    rest=${rest#*,}
  done
  ((${#accepted[@]} <= ACCEPT_MAX_SUBNETS)) ||
    refuse "$ACCEPT_KEY has ${#accepted[@]} subnets; at most $ACCEPT_MAX_SUBNETS subnets are allowed. Correct or clear it: $(accept_howto '<exact subnets, or nothing to clear it>')"
fi
attached=()
while read -r iface dest _gw flags _ref _use _metric mask _rest; do
  [[ $iface == Iface || -z $mask ]] && continue
  d=$(le2int "$dest") m=$(le2int "$mask")
  ((m == 0)) && continue   # default route: the internet, not an attached network
  plen=0; x=$m; while ((x & 0x80000000)); do plen=$((plen + 1)); x=$(((x << 1) & 0xFFFFFFFF)); done
  subnet="$(int2ip "$d")/$plen" covered=0
  # W1-F: a connected route (no gateway flag) is an attached network. It is denied at connect time below,
  # whether or not this RBAC coverage check exempts it.
  is_attached=0
  ((16#$flags & 2)) || { attached+=("$subnet"); is_attached=1; }
  for p in "${denied[@]}"; do
    read -r pip pl <<<"$p"
    pm=$(((0xFFFFFFFF << (32 - pl)) & 0xFFFFFFFF)); ((pl == 0)) && pm=0
    if ((plen >= pl && (d & pm) == ($(ip2int "$pip") & pm))); then covered=1; break; fi
  done
  if ((!covered)); then
    for e in "${exempt[@]}"; do
      if [[ $e == "$subnet" ]]; then
        echo "WARNING: $subnet ($iface) is outside the proxy guard's RBAC ranges; started only because AMASTAN_E2E_UNGUARDED_SUBNETS names it (test harness; the egress rules still deny it)" >&2
        covered=1
      fi
    done
  fi
  is_accepted=0
  for s in "${accepted[@]}"; do
    if [[ $s == "$subnet" ]]; then is_accepted=1; fi
  done
  if ((!covered && is_attached && is_accepted)); then
    echo "WARNING: $subnet ($iface) is outside the proxy guard's deny list; Envoy starts only because $ACCEPT_KEY accepts it (operator setting). The guard's address check does not cover this network; the nftables egress rules still block connections to it" >&2
    covered=1
  fi
  if ((!covered && is_attached)); then
    suggest=$subnet
    if ((${#accepted[@]})); then suggest="$(IFS=,; echo "${accepted[*]}"),$subnet"; fi
    refuse "this container is attached to $subnet ($iface), which is outside the proxy guard's deny list: the guard's address check would let requests through to every service on that network (only the egress rules would still stop them). Put swg-network inside 172.16.0.0/12 (pin its subnet, or Docker's default-address-pools). Or, to accept this network on purpose (exact subnets, comma-separated): $(accept_howto "$suggest")"
  fi
  if ((!covered && is_accepted)); then
    refuse "this container has a route to $subnet through a gateway ($iface), which the proxy guard does not deny: every service there would be reachable through the proxy. $ACCEPT_KEY accepts attached networks only, not one reached through a gateway: remove that route from the Envoy container"
  fi
  ((covered)) || refuse "this container is attached to $subnet ($iface), which the proxy guard does not deny: every service on it would be reachable through the proxy. Put swg-network inside 172.16.0.0/12 (pin its subnet, or Docker's default-address-pools)"
done <"$route_file"

# W1-F connect-time egress guard (F-001, review Part 2 option 2). The RBAC filters check the first address
# of a DNS answer; when it refuses or hangs, Envoy's happy-eyeballs tries the next one. Every upstream
# socket of a dynamic forward proxy cluster carries EGRESS_MARK (checked above), so here, in this
# container's network namespace, nftables resets marked packets to 0/8, loopback, link-local, 172.16/12,
# 224/3, the appliance addresses of this config (its resolved-address deny, rendered from the guard file)
# and every attached subnet, and drops marked IPv6. Static clusters, DNS and replies are unmarked.
# A restart builds a fresh netns and runs this again. compose adds NET_ADMIN for this only: it is dropped
# (setpriv) before Envoy runs, and a marked socket must be refused first. Any failure: no Envoy.
unapplied_holes=()
if allow_line=$(grep -m1 '^# amastan-intranet-allowlist v1 ' "$CONFIG" 2>/dev/null); then
  allow_csv=${allow_line#"# amastan-intranet-allowlist v1 "}
  IFS=',' read -r -a allowlist <<<"$allow_csv"
  for hole in "${allowlist[@]}"; do
    hole="${hole#"${hole%%[![:space:]]*}"}"
    hole="${hole%"${hole##*[![:space:]]}"}"
    [[ -z $hole ]] && continue
    hpref=${hole#*/}; hbase=${hole%/*}
    hlo=$(ip2int "$hbase"); hhi=$((hlo | ((1 << (32 - hpref)) - 1)))
    overlap_net=""
    for asub in "${attached[@]}"; do
      apref=${asub#*/}; abase=${asub%/*}
      alo=$(ip2int "$abase"); ahi=$((alo | ((1 << (32 - apref)) - 1)))
      if ((hlo <= ahi && alo <= hhi)); then
        overlap_net=$asub
        break
      fi
    done
    if [[ -n $overlap_net ]]; then
      echo "WARNING: intranet range $hole is not applied: it overlaps the appliance network $overlap_net; it stays refused until the list is corrected" >&2
      unapplied_holes+=("$hole")
    fi
  done
fi
command -v nft >/dev/null 2>&1 ||
  refuse "the egress guard needs nft, which this image lacks: run the derived image amastan/envoy (Dockerfile.envoy), not the upstream Envoy image"
if nft_line=$(grep -m1 '^# amastan-egress-nft-ipv4 v1 ' "$CONFIG" 2>/dev/null); then
  read -r -a elements <<<"$(sed 's/^# amastan-egress-nft-ipv4 v1 //' <<<"$nft_line" | tr ',' ' ')"
else
  elements=(0.0.0.0/8 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 224.0.0.0/3)
fi
for p in "${denied[@]}"; do read -r pip pl <<<"$p"; elements+=("$pip/$pl"); done
for s in "${attached[@]}"; do elements+=("$s"); done
for h in "${unapplied_holes[@]}"; do elements+=("$h"); done
# A /32 for each IPv4 address of Envoy's own network namespace. It adds cover only for an address with no connected
# route, and runs only when `ip` exists: the shipped image has none, and on Docker bridge networks every address of
# the namespace is inside an attached subnet (denied above). The appliance's host addresses come from the rendered
# deny list; one that changes after the render is not picked up here.
if command -v ip >/dev/null 2>&1; then
  while read -r _ _ family cidr _; do  # "2: eth0    inet 172.18.0.5/16 brd ...": the address is the 4th field
    [[ $family == inet && $cidr =~ ^([0123456789]{1,3}(\.[0123456789]{1,3}){3})/[0123456789]{1,2}$ ]] || continue
    elements+=("${BASH_REMATCH[1]}/32")
  done < <(ip -4 -o addr show 2>/dev/null || true)
fi
mapfile -t elements < <(printf '%s\n' "${elements[@]}" | sort -u)
set_elements=$(printf '%s, ' "${elements[@]}")
# W3-R1: one TCP accept for the data-plane appeal TLS listener before the internal4 reject.
# Marker absent → no exception (fail closed). Marker present but malformed/stale → refuse to start.
appeal_accept=""
appeal_rule=""
ipv4_octet_ok() {
  # Strict dotted-decimal IPv4: four octets 0..255, no leading zeros (01), no extras.
  local ip=$1 a b c d
  [[ $ip =~ ^([0123456789]+)\.([0123456789]+)\.([0123456789]+)\.([0123456789]+)$ ]] || return 1
  a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]} c=${BASH_REMATCH[3]} d=${BASH_REMATCH[4]}
  for o in "$a" "$b" "$c" "$d"; do
    [[ $o =~ ^(0|[123456789][0123456789]{0,2})$ ]] || return 1
    ((10#$o <= 255)) || return 1
  done
  # Reject loopback 127.* and unspecified 0.* (CONNECT hole must never target these).
  ((10#$a == 127 || 10#$a == 0)) && return 1
  return 0
}
if appeal_line=$(grep -m1 '^# amastan-egress-nft-appeal-tls v1 ' "$CONFIG" 2>/dev/null); then
  rest=${appeal_line#"# amastan-egress-nft-appeal-tls v1 "}
  read -r appeal_addr appeal_port extra <<<"$rest"
  if [[ -z $appeal_addr || -z $appeal_port || -n ${extra:-} ]]; then
    refuse "appeal TLS egress marker is malformed (want '# amastan-egress-nft-appeal-tls v1 <ipv4> 8443'): $appeal_line"
  fi
  if [[ $appeal_port != 8443 ]]; then
    refuse "appeal TLS egress marker port must be 8443, not '$appeal_port': $appeal_line"
  fi
  ipv4_octet_ok "$appeal_addr" ||
    refuse "appeal TLS egress marker address is not a usable IPv4 (no leading zeros, not loopback/unspecified): '$appeal_addr'"
  # Stale marker after SWG_DATA_IP change: refuse when the env var is set (including empty).
  if [[ ${SWG_DATA_IP+set} == set && $appeal_addr != "${SWG_DATA_IP}" ]]; then
    refuse "appeal TLS egress marker address '$appeal_addr' does not match SWG_DATA_IP='${SWG_DATA_IP}' (SWG_DATA_IP changed: re-render Envoy configs and restart Envoy)"
  fi
  # The accept is only meaningful when the data /32 is already denied in internal4.
  appeal_in_deny=0
  for e in "${elements[@]}"; do
    [[ $e == "${appeal_addr}/32" || $e == "$appeal_addr" ]] && { appeal_in_deny=1; break; }
  done
  ((appeal_in_deny)) ||
    refuse "appeal TLS egress marker address '$appeal_addr' is not in the internal4 deny set (amastan-egress-nft-ipv4 / resolved-address deny): re-render Envoy configs"
  # Bare IPv4 (no /32): real `nft list chain` canonicalizes `ip daddr <ip>/32` to `ip daddr <ip>`,
  # and rules_want must match that listing exactly or Envoy refuses to start.
  appeal_accept="ip daddr ${appeal_addr} tcp dport ${appeal_port} accept"
  appeal_rule="    ${appeal_accept}
"
fi
rules_want="meta mark != $EGRESS_MARK accept
meta nfproto ipv6 counter drop${appeal_accept:+
$appeal_accept}
ip daddr @internal4 meta l4proto 6 counter reject with tcp reset
ip daddr @internal4 counter drop"
err=$(nft -f - 2>&1 <<NFT
table inet amastan_egress
delete table inet amastan_egress
table inet amastan_egress {
  set internal4 {
    type ipv4_addr
    flags interval
    auto-merge
    elements = { ${set_elements%, } }
  }
  chain output {
    type filter hook output priority 0; policy accept;
    meta mark != $EGRESS_MARK accept
    meta nfproto ipv6 counter drop
${appeal_rule}    ip daddr @internal4 meta l4proto tcp counter reject with tcp reset
    ip daddr @internal4 counter drop
  }
}
NFT
) || { err=${err:-nft -f exited non-zero without a message, as it does without NET_ADMIN}
  refuse "cannot install the egress rules (nftables in this container needs NET_ADMIN: cap_add NET_ADMIN on this service): ${err//$'\n'/ }"; }
listing=$(nft list chain inet amastan_egress output 2>&1) || refuse "cannot verify the egress rules: ${listing//$'\n'/ }"
rules_seen=$(grep -vE '^[[:space:]]*(table |chain |type |\}|$)' <<<"$listing" | sed -E 's/^[[:space:]]+//; s/ packets [0-9]+ bytes [0-9]+//')
grep -qE '^[[:space:]]*type filter hook output priority filter; policy accept;$' <<<"$listing" && [[ $rules_seen == "$rules_want" ]] ||
  refuse "cannot verify the egress rules: nft lists '${rules_seen//$'\n'/ | }' instead of '${rules_want//$'\n'/ | }'"
# Each wanted prefix lies inside one listed element (auto-merge joins neighbours: a/b, a-b or a single a).
set_listing=$(nft list set inet amastan_egress internal4 2>&1) || refuse "cannot verify the egress rules: ${set_listing//$'\n'/ }"
have=()
while read -r tok || [[ -n $tok ]]; do   # the last element has no newline after it
  [[ -n $tok ]] || continue
  [[ $tok =~ ^[0123456789]+(\.[0123456789]+){3}(/[0123456789]+|-[0123456789]+(\.[0123456789]+){3})?$ ]] ||
    refuse "cannot verify the egress rules: unexpected element '$tok' in the internal4 set"
  case $tok in
    */*) lo=$(ip2int "${tok%/*}") hi=$((lo | ((1 << (32 - ${tok#*/})) - 1))) ;;
    *-*) lo=$(ip2int "${tok%-*}") hi=$(ip2int "${tok#*-}") ;;
    *) lo=$(ip2int "$tok") hi=$lo ;;
  esac
  have+=("$lo $hi")
done < <(tr -d '\n\t' <<<"$set_listing" | sed -n 's/.*elements = {\([^}]*\)}.*/\1/p' | tr ',' '\n' | tr -d ' ')
for e in "${elements[@]}"; do
  lo=$(ip2int "${e%/*}") hi=$((lo | ((1 << (32 - ${e#*/})) - 1))) found=0
  for h in "${have[@]}"; do read -r a b <<<"$h"; if ((a <= lo && hi <= b)); then found=1; break; fi; done
  ((found)) || refuse "cannot verify the egress rules: $e is not in the internal4 set"
done
DROP=(setpriv --inh-caps=-net_admin --bounding-set=-net_admin --)
err=$("${DROP[@]}" true 2>&1) || refuse "cannot drop NET_ADMIN before Envoy runs (setpriv): ${err//$'\n'/ }"
# Under the same drop as Envoy: no NET_ADMIN left, an unmarked loopback connection works, SO_MARK can be
# set, and a marked one is reset. A kernel or image where the mark does not work fails here.
read -r -d '' EGRESS_PROBE <<'PERL' || true
use strict; use warnings; use Socket; use Errno qw(ECONNREFUSED);
$SIG{ALRM} = sub { print "the egress probe timed out\n"; exit 1 }; alarm 5;
my $mark = hex($ARGV[0]);
open(my $st, "<", "/proc/self/status") or die "cannot read /proc/self/status: $!\n";
my ($cap) = map { /^CapEff:\s*([0-9a-f]+)/ ? $1 : () } <$st>;
defined $cap or die "no CapEff in /proc/self/status\n";
hex(substr($cap, -8)) & (1 << 12) and die "NET_ADMIN is still effective after the drop (CapEff $cap)\n";
my $lo = inet_aton("127.0.0.1");
socket(my $l, PF_INET, SOCK_STREAM, 0) or die "socket: $!\n";
bind($l, pack_sockaddr_in(0, $lo)) && listen($l, 8) or die "cannot listen on 127.0.0.1: $!\n";
my ($port) = unpack_sockaddr_in(getsockname($l));
socket(my $u, PF_INET, SOCK_STREAM, 0) or die "socket: $!\n";
connect($u, pack_sockaddr_in($port, $lo)) or die "an unmarked connection to 127.0.0.1:$port failed: $!\n";
socket(my $m, PF_INET, SOCK_STREAM, 0) or die "socket: $!\n";
setsockopt($m, SOL_SOCKET, 36, pack("I", $mark))
  or die "cannot set SO_MARK on a socket (Envoy could not mark its upstream connections; it needs NET_RAW): $!\n";
connect($m, pack_sockaddr_in($port, $lo)) and die "a marked connection to 127.0.0.1:$port was accepted: the egress rules do not hold\n";
$! == ECONNREFUSED or die "a marked connection to 127.0.0.1:$port failed with '$!', not a reset\n";
print "ok\n";
PERL
probe=$("${DROP[@]}" perl -e "$EGRESS_PROBE" "$EGRESS_MARK" 2>&1) || true
[[ $probe == ok ]] || refuse "egress guard check: ${probe//$'\n'/ }"

envoy --mode validate -c "$CONFIG"
require_envoy_tls_inputs
exec "${DROP[@]}" envoy "$@"
