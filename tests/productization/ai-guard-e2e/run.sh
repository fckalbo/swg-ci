#!/usr/bin/env bash
# AI guard end to end on the real data path: the real Envoy (pinned image, template rendered by
# the appliance's own renderer with ai_guard on), the real Wasm filter, the real TLS bump, the real
# amastan/ai-guard image, built here from this tree (its compose flags: uid 10004:101, read-only, no
# capabilities, dns 127.0.0.1, isolated internal network) and a real redis:8-alpine with the guard's ACL user.
# Fakes only at the edges: the sidecar (two roles) and the websites.
#
#   client --PROXY v1--> envoy :80 --CONNECT--> tls-bump --HTTP--> envoy :10001 --TLS--> sites
#                          |                                          |
#                          +------- ext_proc over /run/ai-guard/guard-<n>.sock (volume, ro) --> ai-guard
#   ai-guard network (internal, isolated, 172.31.3.0/29): ai-guard, redis-master, sidecar-a (guard fake)
#
# Envoy runs as on the appliance (W1-F): the derived image amastan/envoy:dev (Dockerfile.envoy, the pinned
# Envoy plus nftables), the real entrypoint and NET_ADMIN, so the connect-time egress rules are live. They
# reset the forward proxy's upstream connections to every attached subnet, so the sites' address Envoy uses
# sits behind a router on its own network (a customer host); their aliases stay on the front network.
#
# Plan 5: the guard pulls policy v2 (live, on the Redis version key), the Wasm filter takes its app list and
# fail modes from its 60 s bundle refresh (the classify fake answers it), a leak-drill key signs markers
# (check 29b runs the sidecar's own drill runner in a local amastan/sidecar image, with this branch's code),
# and a last phase restarts the guard with no policy.
#
# Usage: run.sh [TLS_BUMP_IMAGE]   (default: the bump built here from this tree). Local images only, no pulls:
# a missing image is a SKIP (or FAIL under AMASTAN_REQUIRE_LIVE=1); no sidecar image: 29b alone is skipped.
# The Envoy, bump and guard images are built from this tree, and a build that fails is a FAIL. No host ports.
# E2E_KEEP=1 keeps everything for debugging.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
HERE="$ROOT/tests/productization/ai-guard-e2e"
# The bump under test is this tree's, like the guard below: built here under a tag only the e2e harnesses write,
# never amastan/tls-bump:dev (on the programme host that tag predated a change to the bump). An image named as
# the first argument replaces it, and then nothing is built.
BUMP_IMAGE=${1:-amastan/tls-bump:e2e}
# The guard under test is this tree's: built below under a tag only this harness writes. Never
# amastan/ai-guard:dev, which is whatever tree last built it on this host: a guard from another branch sent
# events this branch's sidecar model refuses, and check 1 reported "0 new events" for code that is not here.
GUARD_IMAGE=${AI_GUARD_E2E_IMAGE:-amastan/ai-guard:e2e}   # override only to prove a check can fail
# 29b: the drill runner's code is this branch's (mounted); only its Python packages come from a local
# amastan/sidecar image (building one here would install torch and the requirements from the network). The
# choice is the same on every run and is printed: AI_GUARD_E2E_SIDECAR_IMAGE if set; else the newest image built
# from a commit this tree descends from, with this tree's sidecar/requirements.txt; else the newest local image,
# and the output says it was not checked against this tree.
SIDECAR_IMAGE=${AI_GUARD_E2E_SIDECAR_IMAGE:-}
SIDECAR_NOTE="named by AI_GUARD_E2E_SIDECAR_IMAGE"
if [[ -z $SIDECAR_IMAGE ]]; then
  newest=
  while IFS=$'\t' read -r _ ref; do
    [[ -z $ref || $ref == *'<none>'* ]] && continue
    [[ -n $newest ]] || newest=$ref
    sha=${ref##*:}
    if [[ $sha =~ ^[0-9a-f]{40}$ ]] && git -C "$ROOT" merge-base --is-ancestor "$sha" HEAD 2>/dev/null &&
       git -C "$ROOT" diff --quiet "$sha" -- sidecar/requirements.txt 2>/dev/null; then
      SIDECAR_IMAGE=$ref
      SIDECAR_NOTE="the newest one built from a commit of this branch with this tree's sidecar/requirements.txt"
      break
    fi
  done < <(docker images --format '{{.CreatedAt}}\t{{.Repository}}:{{.Tag}}' amastan/sidecar 2>/dev/null | sort -r)
  if [[ -z $SIDECAR_IMAGE && -n $newest ]]; then
    SIDECAR_IMAGE=$newest
    SIDECAR_NOTE="the newest local one, NOT checked against this tree's sidecar/requirements.txt"
  fi
fi
if [[ -n $SIDECAR_IMAGE ]]; then
  created=$(docker image inspect -f '{{.Created}}' "$SIDECAR_IMAGE" 2>/dev/null || true)
  SIDECAR_NOTE="created ${created:-unknown}; $SIDECAR_NOTE"
  echo "29b packages: $SIDECAR_IMAGE ($SIDECAR_NOTE)"
fi
REDIS_IMAGE=redis:8-alpine
ENVOY_IMAGE=${E2E_ENVOY_IMAGE:-amastan/envoy:dev}   # docker build -f Dockerfile.envoy -t amastan/envoy:dev .
PY_IMAGE=python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89
BUMP_SUBNET=172.31.2.0/29      # the inspected listener's RBAC accepts only this network
GUARD_SUBNET=172.31.3.0/29
# F-001: the forward proxy denies 172.16/12 (Docker's default pools) and never uses Docker's DNS: the site
# answers the .test names itself. Front and site networks are internal macvlan (Docker's bridge firewall
# drops routed off-subnet frames); the router forwards between them.
FRONT_SUBNET=10.213.99.0/24
SITE_SUBNET=10.213.95.0/24
SITE_IP=10.213.95.20          # what the stub DNS answers: routed, not attached to Envoy
ROUTER_FRONT=10.213.99.2
ROUTER_SITE=10.213.95.2
P=aige2e$$
CONTAINERS="$P-envoy $P-bump $P-classify $P-site $P-guard $P-gsidecar $P-redis $P-client $P-drill $P-router"
NETWORKS="$P-front $P-bump $P-guard $P-sitenet"
VOLUME=$P-sock
work=$(mktemp -d "${TMPDIR:-/tmp}/aige2e.XXXXXX")

cleanup() {
  # shellcheck disable=SC2086
  docker rm -fv $CONTAINERS >/dev/null 2>&1 || true
  # shellcheck disable=SC2086
  docker network rm $NETWORKS >/dev/null 2>&1 || true
  docker volume rm "$VOLUME" >/dev/null 2>&1 || true
  rm -rf "$work"
  local left
  left="$(docker ps -aq --filter "name=^$P-" | wc -l) containers, $(docker network ls -q --filter "name=^$P-" | wc -l) networks, $(docker volume ls -q --filter "name=^$P-" | wc -l) volumes"
  echo "cleanup $P: $left left"
}
[[ -n ${E2E_KEEP:-} ]] || trap cleanup EXIT
die() { echo "FAIL: $*" >&2; exit 1; }

# Always build (a cache hit when Dockerfile.envoy is unchanged): a changed Dockerfile is never run stale.
if [[ $ENVOY_IMAGE == amastan/envoy:dev ]]; then
  docker build -q --pull=false -f "$ROOT/Dockerfile.envoy" -t "$ENVOY_IMAGE" "$ROOT" >/dev/null || die "cannot build $ENVOY_IMAGE"
fi
# The same for the bump (Dockerfile.tls-bump) and the guard (ai-guard/Dockerfile), the release's build lines:
# their sources are never run stale.
if [[ -z ${1:-} ]]; then
  docker build -q --pull=false -f "$ROOT/Dockerfile.tls-bump" -t "$BUMP_IMAGE" "$ROOT" >/dev/null || die "cannot build $BUMP_IMAGE"
fi
if [[ -z ${AI_GUARD_E2E_IMAGE:-} ]]; then
  docker build -q --pull=false -f "$ROOT/ai-guard/Dockerfile" -t "$GUARD_IMAGE" "$ROOT" >/dev/null || die "cannot build $GUARD_IMAGE"
fi
# Under AMASTAN_REQUIRE_LIVE=1 a missing local image is FAIL (plain message,
# non-zero). Without the gate, soft-SKIP exit 0 remains (same pattern as
# scripts/ci/test-nginx-https-response-headers.sh).
for img in "$ENVOY_IMAGE" "$PY_IMAGE" "$BUMP_IMAGE" "$GUARD_IMAGE" "$REDIS_IMAGE"; do
  if ! docker image inspect "$img" >/dev/null 2>&1; then
    if [[ "${AMASTAN_REQUIRE_LIVE:-}" == "1" ]]; then
      echo "FAIL: AMASTAN_REQUIRE_LIVE=1 but image not available locally: $img" >&2
      exit 1
    fi
    echo "SKIP: image not available locally: $img"
    exit 0
  fi
done
for sn in "$BUMP_SUBNET" "$GUARD_SUBNET" "$FRONT_SUBNET" "$SITE_SUBNET"; do
  if docker network inspect $(docker network ls -q) -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>/dev/null | tr ' ' '\n' | grep -qx "$sn"; then
    die "subnet $sn is already used by another docker network (another e2e running?)"
  fi
done

# Throwaway CAs ("public" signs the sites and Envoy trusts it; "appliance" is the bump's) and
# per-run dummy secrets. Nothing here is a real secret.
cd "$work"
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -keyout pub.key -out pub.crt -days 2 -subj /CN=e2e-public-ca 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout site.key -out site.csr -subj /CN=ai.test 2>/dev/null
printf 'subjectAltName=DNS:ai.test,DNS:closed.test,DNS:other.test,DNS:blocked.test\n' >site.ext
openssl x509 -req -in site.csr -CA pub.crt -CAkey pub.key -CAcreateserial -out site.crt -days 2 -extfile site.ext 2>/dev/null
mkdir -p bump && openssl req -x509 -newkey rsa:2048 -nodes -keyout bump/ca.key -out bump/ca.crt -days 2 \
  -subj /CN=e2e-appliance-ca -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
TOKEN=$(openssl rand -hex 24)
REDIS_PW=$(openssl rand -hex 24)
GUARD_REDIS_PW=$(openssl rand -hex 24)
openssl rand -hex 32 >drill.key          # the leak-drill key: 0600 (umask), read from the file only, never printed
printf 'AI_GUARD_INTERNAL_TOKEN=%s\nREDIS_PASSWORD=%s\n' "$TOKEN" "$REDIS_PW" >gsidecar.env
printf 'REDIS_PASSWORD=%s\nAI_GUARD_REDIS_PASSWORD=%s\nREDISCLI_AUTH=%s\n' "$REDIS_PW" "$GUARD_REDIS_PW" "$REDIS_PW" >redis.env
printf 'AI_GUARD_INTERNAL_TOKEN=%s\nAI_GUARD_REDIS_URL=redis://aiguard:%s@redis-master:6379/0\n' "$TOKEN" "$GUARD_REDIS_PW" >guard.env

# The static app list (the Wasm plugin config) and, at start, the classify fake's bundle refresh answer.
AI_APPS='[{"id":"aitest","hosts":["ai.test"],"fail_mode":"open"},{"id":"closedtest","hosts":["closed.test"],"fail_mode":"closed"},{"id":"blockedtest","hosts":["blocked.test"],"fail_mode":"open"}]'
# Rendered by the appliance's own renderer: Wasm config with the test catalogue and the drill key, guard
# filters, routes (with their drill twins) and cluster (two workers), the drill sink, download-scan Lua. The
# inline snapshot is an empty suffix table (every host still goes to the classify fake): the Wasm filter starts
# its bundle refresh only once a snapshot is loaded.
python3 - "$ROOT" "$work/envoy.yaml" "$AI_APPS" "$work/drill.key" "$SITE_IP" <<'PY'
import base64, importlib.util, json, struct, sys
from pathlib import Path
root = Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("r", root / "scripts/runtime/render-envoy-configs.py")
r = importlib.util.module_from_spec(spec); spec.loader.exec_module(r)
empty_suffix = struct.pack("<8sHII14s", b"SWGSUF1\0", 1, 0, 0, b"\0" * 14)      # swg-suffix-v1, no rules
cfg = {"enforce": True, "shadow": False, "tls_inspect": True, "classify_jwt": "e2e.e2e.e2e", "file_scan_enabled": True,
       "upload_body_tap": True, "dlp_tap_redis_stream": True, "upload_tap_one_in_n": 1,
       "policy_bundle": json.dumps({"version": 1, "suffix_b64": base64.b64encode(empty_suffix).decode()}),
       "ai_guard": {"enabled": True, "workers": 2, "apps": json.loads(sys.argv[3]),
                    "drill_key": Path(sys.argv[4]).read_text().strip()}}
# The proxy guard: the stub DNS on the site, TEST-NET appliance addresses (none used here).
guard = {"version": 1, "resolvers": [{"address": sys.argv[5], "port": 53}], "resolver_source": "e2e stub",
         "appliance_addresses": ["192.0.2.11", "192.0.2.10"]}
t = (root / "config/envoy-standard.yaml.tmpl").read_text()
out = r.render_text(root, t, cfg, proxy_guard=guard)
assert "amastan.ai_guard.open" in out and "/run/ai-guard/guard-1.sock" in out, "ai_guard blocks not rendered"
assert "ai_drill_sink_cluster" in out, "drill twin routes not rendered"
open(sys.argv[2], "w").write(out)
PY
mkdir -p dynamic && printf 'resources: []\n' >dynamic/listeners.yaml
chmod 0755 "$work" bump dynamic
chmod 0444 bump/ca.crt bump/ca.key pub.crt site.crt site.key dynamic/listeners.yaml
chmod 0600 envoy.yaml drill.key           # envoy.yaml holds the drill key too (Envoy reads it as root)

# Fixed addresses (router .2, site .20) sit below --ip-range, so a container without one never takes them.
docker network create -d macvlan --internal --subnet "$FRONT_SUBNET" --ip-range 10.213.99.128/25 $P-front >/dev/null
docker network create -d macvlan --internal --subnet "$SITE_SUBNET" --ip-range 10.213.95.128/25 $P-sitenet >/dev/null
docker network create --internal --subnet "$BUMP_SUBNET" $P-bump >/dev/null
docker network create --internal -o com.docker.network.bridge.gateway_mode_ipv4=isolated --subnet "$GUARD_SUBNET" $P-guard >/dev/null
docker volume create $VOLUME >/dev/null
front_gw=$(docker network inspect -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}' $P-front)
bump_gw=$(docker network inspect -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}' $P-bump)
host_ip=$(ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
# The host's own addresses the guard must not reach (its isolation self-check, check 19): only real addresses.
# The front network is an internal macvlan, to which Docker gives no gateway: the host has no address on it, and
# inspect prints words there, which the guard would drop without saying so.
selfcheck_hosts=
selfcheck_n=0
for a in "$front_gw" "$bump_gw" "$host_ip"; do
  if [[ $a =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    selfcheck_hosts+="${selfcheck_hosts:+,}$a"
    selfcheck_n=$((selfcheck_n + 1))
  fi
done
[[ $bump_gw =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "the bump network has no gateway address for the guard's self-check: '$bump_gw'"
[[ $front_gw =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && front_note="" || front_note="; the front network has no host address (internal macvlan, no gateway)"

# The guard's side: Redis with the guard's ACL user (compose argv), the guard's fake sidecar, the guard.
docker run -d --name $P-redis --network $P-guard --network-alias redis-master --memory 128m --env-file redis.env \
  "$REDIS_IMAGE" sh -c 'exec redis-server --appendonly yes --requirepass "$REDIS_PASSWORD" --user aiguard on ">$AI_GUARD_REDIS_PASSWORD" "%R~ai:policy:version" "%R~tenant:*:swg:source_by_ip:*" +get +ping +hello +auth "+client|setinfo" "+client|setname"' >/dev/null
docker run -d --name $P-gsidecar --network $P-guard --network-alias sidecar-a --memory 128m --env-file gsidecar.env \
  -v "$HERE/fake_sidecar.py:/app.py:ro" "$PY_IMAGE" python3 /app.py guard >/dev/null
docker network connect --alias guard-sidecar $P-front $P-gsidecar
for _ in $(seq 1 30); do docker exec $P-redis redis-cli ping 2>/dev/null | grep -q PONG && break; sleep 0.5; done
# 33: the guard's Redis user (the compose ACL) reads the version key and the source map and writes nothing. The
# password stays inside the container (REDISCLI_AUTH set there); only the replies' first word leaves it.
acl=$(docker exec $P-redis sh -c 'export REDISCLI_AUTH="$AI_GUARD_REDIS_PASSWORD"
for c in "GET ai:policy:version" "GET tenant:global:swg:source_by_ip:x" "SET ai:chain:status x" \
         "SET ai:policy:version x" "DEL ai:drill:running" "GET ai:chain:status"; do
  r=$(redis-cli --user aiguard --no-auth-warning $c 2>&1); printf "%s\n" "${r%% *}"; done' 2>&1 | tr '\n' ' ')
[[ $acl == "  NOPERM NOPERM NOPERM NOPERM " ]] || die "33: the guard's Redis user is not read-only on its two keys: $acl"
echo "ok 33: Redis user aiguard reads ai:policy:version and source_by_ip; SET ai:chain:status, SET ai:policy:version, DEL ai:drill:running and GET ai:chain:status -> NOPERM"
start_guard() {   # extra docker run arguments: "$@"
  docker run -d --name $P-guard --network $P-guard \
    --user 10004:101 --read-only --cap-drop ALL --security-opt no-new-privileges:true --dns 127.0.0.1 \
    --memory 1g --cpus 2 \
    -e AI_GUARD_WORKERS=2 -e AI_GUARD_SIDECAR_URL=http://sidecar-a:8000 --env-file guard.env \
    -e AI_GUARD_SELFCHECK_HOSTS="$selfcheck_hosts" "$@" \
    -v $VOLUME:/run/ai-guard "$GUARD_IMAGE" >/dev/null
}
start_guard
guard_up=
for _ in $(seq 1 60); do
  if docker exec $P-guard python -m ai_guard --healthcheck >/dev/null 2>&1; then guard_up=1; break; fi
  sleep 0.5
done
[[ -n $guard_up ]] || { docker logs --tail 30 $P-guard 2>&1; die "the guard never answered its health check"; }
echo "guard sockets: $(docker exec $P-guard ls -ln /run/ai-guard | awk 'NR>1 {print $1, $3":"$4, $NF}' | tr '\n' ' ')"

# The front: fake classify sidecar, sites, bump, Envoy (shares only the socket volume with the guard), client.
docker run -d --name $P-classify --network $P-front --network-alias sidecar-a --memory 128m -e E2E_AI_APPS="$AI_APPS" \
  -v "$HERE/fake_sidecar.py:/app.py:ro" "$PY_IMAGE" python3 /app.py classify >/dev/null
docker run -d --name $P-router --network $P-front --ip "$ROUTER_FRONT" --sysctl net.ipv4.ip_forward=1 --memory 64m \
  "$PY_IMAGE" sleep 3600 >/dev/null
docker network connect --ip "$ROUTER_SITE" $P-sitenet $P-router
# The sites: aliases on the front network (the client's site-ctl and its own checks), the address Envoy uses on
# the site network.
docker run -d --name $P-site --network $P-front --network-alias ai.test --network-alias closed.test \
  --network-alias other.test --network-alias blocked.test --network-alias site-ctl --memory 128m \
  -e E2E_DNS_IP="$SITE_IP" -e E2E_DNS_NAMES=ai.test,closed.test,other.test,blocked.test \
  -v "$HERE/fake_ai_site.py:/app.py:ro" -v "$HERE/../e2e_stub_dns.py:/e2e_stub_dns.py:ro" \
  -v "$work/site.crt:/site.crt:ro" -v "$work/site.key:/site.key:ro" \
  "$PY_IMAGE" sh -c 'for _ in $(seq 1 50); do ip -4 addr | grep -q "inet $0/" && exec python3 /app.py; sleep 0.1; done; exit 1' "$SITE_IP" >/dev/null
docker network connect --ip "$SITE_IP" $P-sitenet $P-site
docker run -d --name $P-bump --network $P-bump --network-alias tls-bump --user 10003:10003 --read-only --cap-drop ALL \
  --memory 128m -e BUMP_UPSTREAM=http://envoy-a:10001 -v "$work/bump:/certs:ro" "$BUMP_IMAGE" >/dev/null
# The product's TLS inputs for Envoy (W2-K2): the entrypoint refuses to start without the SDS
# description and the three files of the certificate folder. Throwaway copies, as compose mounts them.
mkdir -p "$work/envoy-certs"
cp "$work/site.crt" "$work/envoy-certs/server.crt"; cp "$work/site.key" "$work/envoy-certs/server.key"
cp "$work/pub.crt" "$work/envoy-certs/ca.crt"
chmod 0755 "$work/envoy-certs"; chmod 0444 "$work/envoy-certs"/*
# The front network is 10.x; the entrypoint refuses an attached network the proxy guard's RBAC does not deny
# (review P2-3) unless a harness names it exactly (it is still denied at connect time). Never set by compose.
# compose's NET_ADMIN, dropped before Envoy runs.
docker run -d --name $P-envoy --network $P-front --network-alias envoy-a --memory 512m --cap-add NET_ADMIN \
  -e AMASTAN_E2E_UNGUARDED_SUBNETS="$FRONT_SUBNET" \
  -v "$work/envoy.yaml:/etc/envoy/envoy.yaml:ro" -v "$work/dynamic:/etc/envoy/dynamic:ro" \
  -v "$ROOT/config/my_wasm_filter.wasm:/etc/envoy/my_wasm_filter.wasm:ro" \
  -v "$ROOT/scripts/runtime/envoy-entrypoint.sh:/usr/local/bin/amastan-envoy-entrypoint.sh:ro" \
  -v "$work/envoy-certs:/etc/envoy/certs:ro" -v "$ROOT/config/envoy-sds-leaf.yaml:/etc/envoy/sds/leaf.yaml:ro" \
  -v "$work/pub.crt:/etc/ssl/certs/ca-certificates.crt:ro" \
  -v $VOLUME:/run/ai-guard:ro \
  --entrypoint /bin/bash "$ENVOY_IMAGE" /usr/local/bin/amastan-envoy-entrypoint.sh \
  envoy -c /etc/envoy/envoy.yaml --disable-hot-restart --concurrency 2 >/dev/null
docker network connect $P-bump $P-envoy --alias envoy-a
docker run -d --name $P-client --network $P-front --memory 256m \
  -v "$HERE/client.py:/client.py:ro" -v "$work/bump/ca.crt:/bump-ca.crt:ro" -v "$work/drill.key:/drill.key:ro" \
  "$PY_IMAGE" sleep 3600 >/dev/null
client_ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$P-front\").IPAddress}}" $P-client)

# The heartbeat IP -> PC map the sidecar keeps; the guard reads it (ACL: read-only on these keys).
docker exec $P-redis redis-cli SET "tenant:global:swg:source_by_ip:$client_ip" \
  '{"hostname":"E2E-PC","os_user":"e2e-user","device_id":"e2e-device-1"}' >/dev/null

for _ in $(seq 1 40); do
  docker logs $P-envoy 2>&1 | grep -q "starting main dispatch loop" && break; sleep 0.5
done
docker logs $P-envoy 2>&1 | grep -q "starting main dispatch loop" || { docker logs --tail 40 $P-envoy 2>&1; die "Envoy did not start"; }
# The site network through the router (a test aid in Envoy's netns, after the entrypoint ran).
docker run --rm --network container:$P-envoy --cap-add NET_ADMIN "$PY_IMAGE" \
  ip route add "$SITE_SUBNET" via "$ROUTER_FRONT" || die "route to the site network"

diag() {
  echo "--- envoy"; docker logs $P-envoy 2>&1 | grep -iE "ext_proc|ai_guard|error|warn|reset|503" | grep -v "Wasm policy snapshot" | tail -25
  echo "--- envoy stats"; docker exec $P-client python3 -c "import urllib.request;print(urllib.request.urlopen('http://envoy-a:9901/stats?filter=ext_proc|ai_guard_cluster',timeout=5).read().decode())" 2>&1 | grep -vE ": 0$" | head -40
  echo "--- bump"; docker logs --tail 15 $P-bump 2>&1
  echo "--- guard"; docker logs --tail 40 $P-guard 2>&1
  # What the guard's sidecar (the fake) holds: counts, and for each event its model refused, which fields
  # (names only, never a value). Refused events are not counted as events by any check.
  echo "--- guard's sidecar ($GUARD_IMAGE)"; docker exec $P-client python3 -c "
import collections, json, urllib.request
st = json.load(urllib.request.urlopen('http://guard-sidecar:8000/__e2e/seen', timeout=5))
print({k: (len(v) if isinstance(v, list) else v) for k, v in sorted(st.items())})
for problems, n in collections.Counter('; '.join(i['problems']) for i in st['invalid']).most_common(5):
    print(f'refused x{n}: {problems}')" 2>&1
}
# E2E_KEEP_GOING=1 (debugging): run every check and every phase, report all failures, exit 1 at the end.
failed=
phase() {
  docker exec -e E2E_KEEP_GOING="${E2E_KEEP_GOING:-}" $P-client python3 /client.py "$@" && return
  diag
  [[ ${E2E_KEEP_GOING:-} == 1 ]] && { failed+=" $1"; return; }
  die "AI guard end to end (phase $1)"
}

echo "client $client_ip; guard selfcheck hosts ($selfcheck_n): $selfcheck_hosts$front_note"
# A failure outside a client phase: diagnostics, then stop (or note it and go on with E2E_KEEP_GOING=1).
failed_step() {
  diag
  [[ ${E2E_KEEP_GOING:-} == 1 ]] && { failed+=" $1"; return; }
  die "AI guard end to end ($1)"
}

phase main "$client_ip"

# 29b: the sidecar's own drill runner (sidecar/app/ai_pack/drill.run_drill, this branch's code, read-only) through
# Envoy, in a sidecar image for its packages. Same flags as the guard where they apply: no capabilities, read-only.
if [[ -z $SIDECAR_IMAGE ]]; then
  echo "SKIP 29b: no local amastan/sidecar image for the drill runner's Python packages (AI_GUARD_E2E_SIDECAR_IMAGE)"
else
  drill_rc=0
  drill_out=$(docker run --rm --pull=never --name $P-drill --network $P-front --memory 512m \
    --user "$(id -u):$(id -g)" --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    -e PYTHONDONTWRITEBYTECODE=1 \
    -v "$ROOT/sidecar:/src:ro" -v "$ROOT/config/ai-guard:/config/ai-guard:ro" \
    -v "$HERE/drill_runner.py:/drill_runner.py:ro" -v "$work/bump/ca.crt:/bump-ca.crt:ro" -v "$work/drill.key:/drill.key:ro" \
    --entrypoint env "$SIDECAR_IMAGE" -u PROMETHEUS_MULTIPROC_DIR python -I /drill_runner.py 2>&1) || drill_rc=$?
  if (( drill_rc == 0 )) && grep -q '^ok 29b' <<<"$drill_out"; then
    grep '^ok 29b' <<<"$drill_out"
    echo "    (29b packages from $SIDECAR_IMAGE: $SIDECAR_NOTE)"
  else
    echo "$drill_out" | tail -25
    grep -q '^FAIL 29b' <<<"$drill_out" || echo "FAIL 29b: the drill runner exited $drill_rc"
    failed_step 29b
  fi
fi

docker stop -t 10 $P-guard >/dev/null
phase down "$client_ip"
docker start $P-guard >/dev/null
phase up "$client_ip" "$(date +%s.%N)"
if out=$(docker exec $P-guard python -m ai_guard --selfcheck 2>&1); then
  echo "ok 19: python -m ai_guard --selfcheck in the guard container -> exit 0 ($out; host addresses checked: the guard's own 172.17.0.1 and $selfcheck_n from this harness: $selfcheck_hosts)"
else
  echo "FAIL 19: python -m ai_guard --selfcheck -> $out"
  failed_step selfcheck
fi

# 32: a new guard container while the policy route answers 503 and the catalogue file is missing: no policy at all.
phase nopolicy-arm "$client_ip"
docker logs $P-guard >guard-1.log 2>&1         # the first guard's logs, for 14b
docker stop -t 10 $P-guard >/dev/null
docker rm $P-guard >/dev/null
start_guard -e AI_GUARD_CATALOGUE_PATH=/nonexistent/ai-guard/catalogue.yaml
states=
for _ in $(seq 1 60); do
  states=$(docker exec $P-guard python -c 'from ai_guard.__main__ import env_socket_dir, env_workers, probe_state, socket_paths
print(" ".join(probe_state(p, 1.0) for p in socket_paths(env_socket_dir(), env_workers())))' 2>/dev/null || true)
  [[ $states == "not_serving not_serving" ]] && break
  sleep 0.5
done
if [[ $states == "not_serving not_serving" ]]; then
  echo "guard restarted with no policy: workers $states"
  phase nopolicy "$client_ip"
else
  echo "FAIL 32: the guard started with no policy does not answer NOT_SERVING (workers: ${states:-no answer})"
  failed_step nopolicy
fi

phase final "$client_ip"

# 14b: the guards' own logs (both containers), plus the drill key and markers in every container log we own that
# sees traffic. Same words as client.py FAR_WORDS, the card in ASCII, Arabic-Indic digits and \u escapes. grep -q:
# nothing matched is ever printed.
docker logs $P-guard >guard-2.log 2>&1
docker logs $P-envoy >envoy.log 2>&1
docker logs $P-bump >bump.log 2>&1
if grep -qiE '4111|٤١١١|u0664|zebra|quartz|sentinel|lorem|ipsum|consectetur|0123456789|0000123456789012' guard-1.log guard-2.log; then
  die "the guard's own logs hold card digits or prompt text"
fi
if grep -qiF -f drill.key guard-1.log guard-2.log envoy.log bump.log; then
  die "the drill key is in a container log (guard, Envoy or bump)"
fi
if grep -qE 'v1\.[0-9]+\.[0-9a-f]{16}\.[0-9a-f]{64}' guard-1.log guard-2.log envoy.log bump.log; then
  die "a drill marker is in a container log (guard, Envoy or bump)"
fi
echo "ok 14b: the guards' logs hold no card digits (ASCII, Arabic-Indic, escaped) and no prompt words; guard, Envoy" \
  "and bump logs hold no drill key and no drill marker"
[[ -z $failed ]] || die "AI guard end to end (failed phases:$failed)"
echo "OK: AI guard end to end"
