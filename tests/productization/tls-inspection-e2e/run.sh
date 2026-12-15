#!/usr/bin/env bash
# HTTPS inspection end to end on the host, with the real Envoy template, the real Wasm
# filter and the real amastan-tls-bump image. Fakes only at the edges: the sidecar (fixed
# verdicts) and the website (HTTPS with a certificate from a throwaway "public" CA that
# Envoy trusts here instead of the system bundle).
#
#   client --PROXY v1--> envoy :80 --CONNECT--> tls-bump --HTTP--> envoy :10001 --TLS--> site
#
# The block page's appeal, as a browser does it: the page fetched through the proxy, its form's action
# and token taken from the page, the form posted through the proxy to the appliance's data address (a
# TEST-NET address here, never routed: the proxy hands POST /appeal for that host to the sidecar).
#
# Envoy runs as on the appliance (W1-F): the derived image amastan/envoy:dev (Dockerfile.envoy, the pinned
# Envoy plus nftables), the real entrypoint, NET_ADMIN, so the connect-time egress rules are live. They
# reset the forward proxy's upstream connections to every attached subnet, so the site Envoy reaches sits
# behind a router on its own network (a customer host), not on the front network.
#
# Usage: run.sh [TLS_BUMP_IMAGE]   (default: the bump built here from this tree, Dockerfile.tls-bump)
# Needs docker and the pinned Envoy, Go, distroless and python images locally (no network pulls; building
# amastan/envoy:dev when it is missing fetches nftables from the Ubuntu archive). Without one of them the
# harness fails (exit 1) and names the command that gets the image.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
HERE="$ROOT/tests/productization/tls-inspection-e2e"
# The bump under test is this tree's: built below under a tag only the e2e harnesses write, never
# amastan/tls-bump:dev (whatever tree last built that tag on the host; on the programme host it predated a
# change to the bump). An image named as the first argument replaces it, and then nothing is built.
BUMP_IMAGE=${1:-amastan/tls-bump:e2e}
ENVOY_IMAGE=${E2E_ENVOY_IMAGE:-amastan/envoy:dev}
PY_IMAGE=python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89
P=tlse2e$$
# F-001: the forward proxy denies 172.16/12 (Docker's default pools) and never uses Docker's DNS: the site
# answers the .test names itself. Both networks are internal macvlan (Docker's bridge firewall drops routed
# off-subnet frames); the router forwards between them.
FRONT_SUBNET=10.213.98.0/24
SITE_SUBNET=10.213.96.0/24
SITE_IP=10.213.96.20          # what the stub DNS answers: routed, not attached to Envoy
ROUTER_FRONT=10.213.98.2
ROUTER_SITE=10.213.96.2
# The appliance's addresses in this harness (TEST-NET-1, attached to nothing): the proxy guard denies
# them as destinations, and the data address is where the block page's appeal form posts.
MGMT_ADDR=192.0.2.11
DATA_ADDR=192.0.2.10
work=$(mktemp -d "${TMPDIR:-/tmp}/tlse2e.XXXXXX")
cleanup() {
  docker rm -f $P-envoy $P-bump $P-sidecar $P-site $P-client $P-router >/dev/null 2>&1 || true
  docker network rm $P-front $P-bump $P-sitenet >/dev/null 2>&1 || true
  rm -rf "$work"
}
[[ -n ${E2E_KEEP:-} ]] || trap cleanup EXIT
die() { echo "FAIL: $*" >&2; exit 1; }
# Always build (a cache hit when the sources are unchanged): a changed bump or Dockerfile is never run stale.
if [[ -z ${1:-} ]]; then
  docker build -q --pull=false -f "$ROOT/Dockerfile.tls-bump" -t "$BUMP_IMAGE" "$ROOT" >/dev/null || die "cannot build $BUMP_IMAGE"
fi
if [[ $ENVOY_IMAGE == amastan/envoy:dev ]]; then
  docker build -q --pull=false -f "$ROOT/Dockerfile.envoy" -t "$ENVOY_IMAGE" "$ROOT" >/dev/null || die "cannot build $ENVOY_IMAGE"
fi
# An image this run needs and the host does not have is a failure, never a skip: a run that proved
# nothing must not look green (it used to print SKIP and exit 0). The line names how to get the image.
how_to_get() {
  case $1 in
    amastan/tls-bump:e2e) echo "docker build -f $ROOT/Dockerfile.tls-bump -t $1 $ROOT" ;;
    amastan/envoy:dev) echo "docker build -f $ROOT/Dockerfile.envoy -t $1 $ROOT" ;;
    "$PY_IMAGE") echo "docker pull $1" ;;
    *) echo "an image named to this harness: build or pull it first" ;;
  esac
}
for img in "$ENVOY_IMAGE" "$PY_IMAGE" "$BUMP_IMAGE"; do
  docker image inspect "$img" >/dev/null 2>&1 || die "image not available locally: $img (get it with: $(how_to_get "$img"))"
done

# Throwaway CAs: "public" (signs the site; Envoy trusts it) and "appliance" (the bump).
cd "$work"
openssl req -x509 -newkey rsa:2048 -nodes -keyout pub.key -out pub.crt -days 2 -subj /CN=e2e-public-ca 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout site.key -out site.csr -subj /CN=site.test 2>/dev/null
printf 'subjectAltName=DNS:site.test,DNS:blocked.test\n' >site.ext
openssl x509 -req -in site.csr -CA pub.crt -CAkey pub.key -CAcreateserial -out site.crt -days 2 -extfile site.ext 2>/dev/null
mkdir -p bump && openssl req -x509 -newkey rsa:2048 -nodes -keyout bump/ca.key -out bump/ca.crt -days 2 \
  -subj /CN=e2e-appliance-ca -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
chmod 0444 bump/ca.crt bump/ca.key pub.crt site.crt site.key

# Rendered by the appliance's own renderer (Wasm config and download-scan Lua).
python3 - "$ROOT" "$work/envoy.yaml" "$SITE_IP" "$MGMT_ADDR" "$DATA_ADDR" <<'PY'
import importlib.util, sys
from pathlib import Path
root = Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("r", root / "scripts/runtime/render-envoy-configs.py")
r = importlib.util.module_from_spec(spec); spec.loader.exec_module(r)
# appeal_bypass_host: what the sidecar writes for APPEAL_BASE_URL=http://<data address> (its host).
cfg = {"enforce": True, "shadow": False, "tls_inspect": True, "classify_jwt": "e2e.e2e.e2e", "file_scan_enabled": True,
       "upload_body_tap": True, "dlp_tap_redis_stream": True, "upload_tap_one_in_n": 1,
       "appeal_bypass_host": sys.argv[5]}
# The proxy guard: the stub DNS on the site, the appliance's TEST-NET addresses (denied as destinations).
guard = {"version": 1, "resolvers": [{"address": sys.argv[3], "port": 53}], "resolver_source": "e2e stub",
         "appliance_addresses": [sys.argv[4], sys.argv[5]]}
t = (root / "config/envoy-standard.yaml.tmpl").read_text()
open(sys.argv[2], "w").write(r.render_text(root, t, cfg, proxy_guard=guard))
PY
mkdir -p dynamic && printf 'resources: []\n' >dynamic/listeners.yaml
chmod -R a+rX "$work"

# Fixed addresses (router .2, site .20) sit below --ip-range, so a container without one never takes them.
docker network create -d macvlan --internal --subnet "$FRONT_SUBNET" --ip-range 10.213.98.128/25 $P-front >/dev/null
docker network create -d macvlan --internal --subnet "$SITE_SUBNET" --ip-range 10.213.96.128/25 $P-sitenet >/dev/null
docker network create --internal --subnet 172.31.2.0/29 $P-bump >/dev/null
docker run -d --name $P-router --network $P-front --ip "$ROUTER_FRONT" --sysctl net.ipv4.ip_forward=1 \
  "$PY_IMAGE" sleep 3600 >/dev/null
docker network connect --ip "$ROUTER_SITE" $P-sitenet $P-router

docker run -d --name $P-sidecar --network $P-front --network-alias sidecar-a \
  -e E2E_APPEAL_BASE_URL="http://$DATA_ADDR" \
  -v "$HERE/fake_sidecar.py:/app.py:ro" "$PY_IMAGE" python3 /app.py >/dev/null
# The site: aliases on the front network (the client's own checks), the address Envoy uses on the site network.
docker run -d --name $P-site --network $P-front --network-alias site.test --network-alias blocked.test \
  -e E2E_DNS_IP="$SITE_IP" -e E2E_DNS_NAMES=site.test,blocked.test \
  -v "$HERE/fake_site.py:/app.py:ro" -v "$HERE/../e2e_stub_dns.py:/e2e_stub_dns.py:ro" \
  -v "$work/site.crt:/site.crt:ro" -v "$work/site.key:/site.key:ro" \
  "$PY_IMAGE" sh -c 'for _ in $(seq 1 50); do ip -4 addr | grep -q "inet $0/" && exec python3 /app.py; sleep 0.1; done; exit 1' "$SITE_IP" >/dev/null
docker network connect --ip "$SITE_IP" $P-sitenet $P-site
docker run -d --name $P-bump --network $P-bump --network-alias tls-bump --user 10003:10003 --read-only --cap-drop ALL \
  -e BUMP_UPSTREAM=http://envoy-a:10001 -v "$work/bump:/certs:ro" "$BUMP_IMAGE" >/dev/null
# The product's TLS inputs for Envoy (W2-K2): the entrypoint refuses to start without the SDS
# description and the three files of the certificate folder. Throwaway copies, as compose mounts them.
mkdir -p "$work/envoy-certs"
cp "$work/site.crt" "$work/envoy-certs/server.crt"; cp "$work/site.key" "$work/envoy-certs/server.key"
cp "$work/pub.crt" "$work/envoy-certs/ca.crt"
chmod 0755 "$work/envoy-certs"; chmod 0444 "$work/envoy-certs"/*
# compose's entrypoint argv and NET_ADMIN (dropped before Envoy runs). The front network is 10.x, outside the
# proxy guard's RBAC ranges: the P2-3 check needs the harness exemption (it is still denied at connect time).
docker run -d --name $P-envoy --network $P-front --network-alias envoy-a --cap-add NET_ADMIN \
  -e AMASTAN_E2E_UNGUARDED_SUBNETS="$FRONT_SUBNET" \
  -v "$work/envoy.yaml:/etc/envoy/envoy.yaml:ro" -v "$work/dynamic:/etc/envoy/dynamic:ro" \
  -v "$ROOT/config/my_wasm_filter.wasm:/etc/envoy/my_wasm_filter.wasm:ro" \
  -v "$ROOT/scripts/runtime/envoy-entrypoint.sh:/usr/local/bin/amastan-envoy-entrypoint.sh:ro" \
  -v "$work/envoy-certs:/etc/envoy/certs:ro" -v "$ROOT/config/envoy-sds-leaf.yaml:/etc/envoy/sds/leaf.yaml:ro" \
  -v "$work/pub.crt:/etc/ssl/certs/ca-certificates.crt:ro" \
  --entrypoint /bin/bash "$ENVOY_IMAGE" /usr/local/bin/amastan-envoy-entrypoint.sh \
  envoy -c /etc/envoy/envoy.yaml --disable-hot-restart >/dev/null
docker network connect $P-bump $P-envoy --alias envoy-a

# F-318: bounded backoff wait (default 90s) — fixed 30×1s was flaky under host load.
# shellcheck disable=SC1091
source "$HERE/wait_envoy_ready.inc.sh"
wait_envoy_ready_docker "$P-envoy" "${E2E_ENVOY_READY_TIMEOUT_SEC:-90}" || die "Envoy did not start"
# The site network through the router (a test aid in Envoy's netns, after the entrypoint ran).
docker run --rm --network container:$P-envoy --cap-add NET_ADMIN "$PY_IMAGE" \
  ip route add "$SITE_SUBNET" via "$ROUTER_FRONT" || die "route to the site network"
sleep 2
docker run --rm --name $P-client --network $P-front -v "$HERE/client.py:/client.py:ro" -v "$work/bump/ca.crt:/bump-ca.crt:ro" \
  "$PY_IMAGE" python3 /client.py envoy-a 80 "$DATA_ADDR" || {
  echo "--- envoy"; docker logs $P-envoy 2>&1 | grep -iE "lua|script|CONNECT|verdict|bump|error|upstream reset|503|cluster|route" | grep -v "Wasm policy snapshot" | tail -25
  echo "--- bump"; docker logs --tail 20 $P-bump 2>&1
  echo "--- sidecar"; docker logs --tail 20 $P-sidecar 2>&1
  die "HTTPS inspection end to end"
}
echo "OK: HTTPS inspection end to end"
