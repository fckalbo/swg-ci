#!/usr/bin/env bash
# F-083 (W1-G) live proof, small and offline: HAProxy from the image the compose file pins,
# with the real config, a stub sidecar and NO Envoy, on a private Docker network this script
# creates and removes. No published ports (every probe runs from a client container on the
# same private network), no pull, no product stack.
#
# Shows, for config/haproxy.cfg (HA) and config/haproxy/haproxy-standard.cfg (standard/Lite):
#   1. HAProxy starts and stays up with no Envoy;
#   2. the device frontend :8443 (TLS -> sidecar 8002) answers normally;
#   3. :80 answers 503 at once, :443 is closed at once (no hang);
#   4. a stub started in Envoy's place (alias envoy-a) is used without restarting HAProxy.
#
# Run: /home/odinzero/vm-work/team/bin/capped -m 4G -- tests/scripts/test_haproxy_envoy_down_live.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
STUB_IMAGE="${W1G_STUB_IMAGE:-python:3.12-alpine}"
HAPROXY_IMAGE="$(sed -n 's/^ *image: \(haproxy:[^ ]*\)$/\1/p' "$REPO_ROOT/docker-compose.yml" | head -n1)"
TAG="w1g-$$"
WORK="$(mktemp -d)"
NET=""

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
say() { printf '%s\n' "$*"; }

cleanup() {
  local c
  for c in "$TAG-haproxy" "$TAG-sidecar" "$TAG-envoy"; do
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
  [[ -n $NET ]] && docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

[[ -n $HAPROXY_IMAGE ]] || fail "haproxy image pin not found in docker-compose.yml"
docker image inspect "$HAPROXY_IMAGE" >/dev/null 2>&1 || fail "pinned $HAPROXY_IMAGE not in the local store (never pulled): cannot verify"
docker image inspect "$STUB_IMAGE" >/dev/null 2>&1 || fail "stub image $STUB_IMAGE not in the local store (never pulled): cannot verify"
command -v openssl >/dev/null || fail "openssl needed for the throwaway :8443 certificate"

# Private network in 10.213.0.0/16 (never a fixed 172.31.x); retry on a taken /24.
for _ in 1 2 3 4 5 6 7 8; do
  sub="10.213.$((RANDOM % 250 + 1)).0/24"
  if docker network create --driver bridge --subnet "$sub" "$TAG" >/dev/null 2>&1; then
    NET="$TAG"
    break
  fi
done
[[ -n $NET ]] || fail "could not create a private network in 10.213.0.0/16"
say "network $NET subnet $(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$NET")"

openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=w1g-live -addext subjectAltName=DNS:w1g-live -days 1 \
  -keyout "$WORK/k.pem" -out "$WORK/c.pem" >/dev/null 2>&1
cat "$WORK/c.pem" "$WORK/k.pem" >"$WORK/sidecar-8443.pem"
chmod 0644 "$WORK/sidecar-8443.pem"   # throwaway test certificate; haproxy runs as uid 99

# Stub sidecar: GET /health and /pilot/status -> 200 on 8002 (the :8443 backend port).
cat >"$WORK/sidecar_stub.py" <<'PY'
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"stub":"sidecar","path":"%s"}' % self.path.encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
ThreadingHTTPServer(("0.0.0.0", 8002), H).serve_forever()
PY

# Stub Envoy: :80 and :443, reads the PROXY v2 header + request, answers a fixed HTTP 200.
cat >"$WORK/envoy_stub.py" <<'PY'
import socket, threading
def serve(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port)); s.listen(64)
    while True:
        c, _ = s.accept()
        def h(c=c):
            try:
                c.settimeout(2)
                try: c.recv(65536)
                except OSError: pass
                body = b"envoy-stub-%d" % port
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
            finally:
                c.close()
        threading.Thread(target=h, daemon=True).start()
for p in (80, 443):
    threading.Thread(target=serve, args=(p,), daemon=True).start()
threading.Event().wait()
PY

# Client probes, run inside the private network.
cat >"$WORK/probe.py" <<'PY'
import socket, ssl, sys, time
host, what = sys.argv[1], sys.argv[2]
t0 = time.monotonic()
def done(res):
    print(f"{what}: {res} in {time.monotonic() - t0:.2f}s"); sys.exit(0)
try:
    if what == "8443":
        # Verified against the throwaway certificate itself (CN w1g-live).
        ctx = ssl.create_default_context(cafile="/ca.pem")
        with socket.create_connection((host, 8443), timeout=10) as raw, \
                ctx.wrap_socket(raw, server_hostname="w1g-live") as s:
            ver = s.version()
            s.sendall(b"GET /pilot/status HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            data = b""
            while chunk := s.recv(4096): data += chunk
        done(f"{ver} -> " + data.split(b"\r\n", 1)[0].decode() + " body=" + data.split(b"\r\n\r\n", 1)[-1].decode())
    if what == "80":
        with socket.create_connection((host, 80), timeout=10) as s:
            s.settimeout(10)
            s.sendall(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            data = b""
            while chunk := s.recv(4096): data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        done(head.split(b"\r\n", 1)[0].decode() + " body=" + body.decode().strip())
    if what == "443":
        with socket.create_connection((host, 443), timeout=10) as s:
            s.settimeout(10)
            try:
                s.sendall(b"\x16\x03\x01\x00\x05hello")
                data = b""
                while chunk := s.recv(4096): data += chunk
            except ConnectionResetError:
                done("connection reset")
        done("closed by HAProxy (no data)" if not data else "data: " + data.split(b"\r\n", 1)[0].decode() + " body=" + data.partition(b"\r\n\r\n")[2].decode())
except socket.timeout:
    print(f"{what}: TIMEOUT (hang) after {time.monotonic() - t0:.2f}s"); sys.exit(2)
except ConnectionRefusedError:
    done("connection refused")
PY

probe() {
  docker run --rm --pull never --network "$NET" -v "$WORK/probe.py:/probe.py:ro" \
    -v "$WORK/c.pem:/ca.pem:ro" "$STUB_IMAGE" \
    python3 -I /probe.py "$TAG-haproxy" "$1"
}

run_case() {
  local label=$1 cfg=$2 out started0 started1 restarts
  say ""
  say "=== $label: $cfg"
  docker run -d --pull never --name "$TAG-sidecar" --network "$NET" --network-alias sidecar-a \
    -v "$WORK/sidecar_stub.py:/s.py:ro" "$STUB_IMAGE" python3 -I /s.py >/dev/null
  docker run -d --pull never --name "$TAG-haproxy" --network "$NET" \
    -v "$REPO_ROOT/$cfg:/usr/local/etc/haproxy/haproxy.cfg:ro" \
    -v "$WORK/sidecar-8443.pem:/usr/local/etc/haproxy/certs/sidecar-8443.pem:ro" \
    "$HAPROXY_IMAGE" >/dev/null
  sleep 5
  [[ $(docker inspect -f '{{.State.Status}}' "$TAG-haproxy") == running ]] || {
    docker logs "$TAG-haproxy" 2>&1 | tail -n 20 >&2; fail "$label: HAProxy is not running without Envoy"; }
  started0=$(docker inspect -f '{{.State.StartedAt}}' "$TAG-haproxy")
  say "haproxy without Envoy: $(docker inspect -f 'status={{.State.Status}} restarts={{.RestartCount}}' "$TAG-haproxy")"
  docker logs "$TAG-haproxy" 2>&1 | grep -Ei 'envoy|alert|warning' | head -n 6 | sed 's/^/  haproxy log: /' || true

  out=$(probe 8443) || fail "$label: 8443 probe: $out"; say "$out"
  [[ $out == *"200 OK"*'"stub":"sidecar"'* ]] || fail "$label: :8443 did not reach the sidecar"
  # The listener probe amastan-stack-up runs (lib-stack-prepare.sh prep_haproxy_listens) works on
  # this image: open :8443 succeeds, a closed port fails.
  docker exec "$TAG-haproxy" timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/8443' ||
    fail "$label: stack-up listener probe failed on an open :8443"
  if docker exec "$TAG-haproxy" timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/8444' 2>/dev/null; then
    fail "$label: stack-up listener probe passed on a closed port"
  fi
  say "stack-up listener probe: :8443 open -> ok, closed :8444 -> fails (as it must)"
  out=$(probe 80) || fail "$label: 80 probe: $out"; say "$out"
  [[ $out == *" 503 "* ]] || fail "$label: :80 did not answer 503 without Envoy"
  out=$(probe 443) || fail "$label: 443 probe: $out"; say "$out"
  [[ $out == *"closed by HAProxy"* || $out == *"connection reset"* ]] || fail "$label: :443 did not fail cleanly"

  say "starting a stub in Envoy's place (alias envoy-a); HAProxy is not touched"
  docker run -d --pull never --name "$TAG-envoy" --network "$NET" --network-alias envoy-a \
    -v "$WORK/envoy_stub.py:/e.py:ro" "$STUB_IMAGE" python3 -I /e.py >/dev/null
  local i ok=""
  for i in $(seq 1 30); do
    out=$(probe 80 || true)
    if [[ $out == *"200 OK body=envoy-stub-80"* ]]; then ok=1; break; fi
    sleep 1
  done
  [[ -n $ok ]] || fail "$label: HAProxy did not pick up Envoy within ~30s: $out"
  say "$out (after ~${i}s)"
  out=$(probe 443) || fail "$label: 443 probe after Envoy: $out"; say "$out"
  [[ $out == *"envoy-stub-443"* ]] || fail "$label: :443 did not reach Envoy once it was up"
  out=$(probe 8443) || fail "$label: 8443 probe after Envoy: $out"; say "$out"
  [[ $out == *"200 OK"* ]] || fail "$label: :8443 broke once Envoy came up"
  started1=$(docker inspect -f '{{.State.StartedAt}}' "$TAG-haproxy")
  restarts=$(docker inspect -f '{{.RestartCount}}' "$TAG-haproxy")
  [[ $started0 == "$started1" && $restarts == 0 ]] || fail "$label: HAProxy restarted ($started0 -> $started1, restarts=$restarts)"
  say "haproxy not restarted: StartedAt unchanged ($started1), restarts=$restarts"
  docker logs "$TAG-haproxy" 2>&1 | grep -Ei 'envoy_a(_tls)? .*(UP|DOWN)|is UP|is DOWN|resolution' | tail -n 4 | sed 's/^/  haproxy log: /' || true

  # Review P4-2: Envoy dies while HAProxy runs. Measure the window before :80 answers 503
  # (until the checks mark Envoy down it may close with no reply); never a hang.
  say "stopping the Envoy stub; probing :80 until it answers 503"
  docker rm -f "$TAG-envoy" >/dev/null
  local t0=$SECONDS empty=0 got=""
  while ((SECONDS - t0 < 20)); do
    out=$(probe 80) || fail "$label: :80 hung or failed after Envoy died: $out"
    if [[ $out == *" 503 "* ]]; then got=1; break; fi
    empty=$((empty + 1))
    sleep 0.5
  done
  [[ -n $got ]] || fail "$label: :80 never answered 503 within 20s after Envoy died: $out"
  say "$out (first 503 ~$((SECONDS - t0))s after Envoy died; $empty earlier probe(s) closed with no 503)"

  docker rm -f "$TAG-haproxy" "$TAG-sidecar" >/dev/null
  say "PASS: $label"
}

say "haproxy image $HAPROXY_IMAGE"
run_case "HA layout" config/haproxy.cfg
run_case "standard/Lite layout" config/haproxy/haproxy-standard.cfg
say ""
say "OK: HAProxy serves :8443 without Envoy, fails :80/:443 cleanly, picks Envoy up without a restart"
