#!/usr/bin/env bash
# W2-J / F-103 live proof (CTO): dead Envoy → :80 answers 503 within 3s (10/10);
# a 2s Envoy pause must not reset a connection that was opened before the pause.
#
# W2-PF3: the 3 s are measured the way the proof VM measured them (QA, tools/w2_envoy_stop.sh):
# one client that sends a request, waits for its answer (at most 5 s), pauses 0.2 s and sends the
# next; Envoy ended once with `docker stop -t 1` (SIGTERM: Envoy exits at once) and once with
# `docker kill`, twice each; time from the stop/kill command to the first 503 that client gets.
# A request that HAProxy had already sent to the dead Envoy counts with its whole wait: that is
# what made the VM see 4.0-4.4 s while a client with 0.3 s timeouts saw 2.9 s (retries 3 x
# timeout connect 1 s to an address that no longer answers).
#
# Not run in cloud CI. Proof VM:
#   AMASTAN_REQUIRE_LIVE=1 tests/scripts/test_haproxy_f103_dead_envoy_live.sh
#
# Private network in 10.213.0.0/16; pinned haproxy:2.9@sha256:81506628494800519f82caf4128cb693df21ee5f38fca467224fcff508d537de
# with --pull never; stub backends only. Honours TMPDIR via mktemp -d.
set -euo pipefail

if [[ "${AMASTAN_REQUIRE_LIVE:-}" != "1" ]]; then
  echo "SKIP: set AMASTAN_REQUIRE_LIVE=1 to run this live HAProxy proof"
  exit 0
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HAPROXY_IMAGE="haproxy:2.9@sha256:81506628494800519f82caf4128cb693df21ee5f38fca467224fcff508d537de"
STUB_IMAGE="${W1G_STUB_IMAGE:-python:3.12-alpine}"
TAG="w2j-f103-$$"
WORK="$(mktemp -d)"
NET=""

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
say() { printf '%s\n' "$*"; }

cleanup() {
  local c
  for c in "$TAG-haproxy" "$TAG-sidecar" "$TAG-envoy" "$TAG-client"; do
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
  [[ -n $NET ]] && docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

docker image inspect "$HAPROXY_IMAGE" >/dev/null 2>&1 || fail "pinned $HAPROXY_IMAGE not in the local store (--pull never)"
docker image inspect "$STUB_IMAGE" >/dev/null 2>&1 || fail "stub image $STUB_IMAGE not in the local store"

for _ in 1 2 3 4 5 6 7 8; do
  sub="10.213.$((RANDOM % 250 + 1)).0/24"
  if docker network create --driver bridge --subnet "$sub" "$TAG" >/dev/null 2>&1; then
    NET="$TAG"
    break
  fi
done
[[ -n $NET ]] || fail "could not create a private network in 10.213.0.0/16"

# Throwaway cert at the path both configs bind (mounted read-only into the container).
mkdir -p "$WORK/certs"
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=w2j-live -addext subjectAltName=DNS:w2j-live -days 1 \
  -keyout "$WORK/certs/k.pem" -out "$WORK/certs/c.pem" >/dev/null 2>&1
cat "$WORK/certs/c.pem" "$WORK/certs/k.pem" >"$WORK/certs/sidecar-8443.pem"
chmod 0644 "$WORK/certs/sidecar-8443.pem"

# Patch both configs: strip daemon, point Envoy/sidecar at aliases on this network.
for src in "$REPO_ROOT/config/haproxy.cfg" "$REPO_ROOT/config/haproxy/haproxy-standard.cfg"; do
  base="$(basename "$src")"
  sed -e '/^[[:space:]]*daemon$/d' \
      -e 's/envoy-a/envoy/g' \
      -e 's/envoy-b/envoy/g' \
      -e 's/sidecar-a/sidecar/g' \
      -e 's/sidecar-b/sidecar/g' \
      "$src" >"$WORK/$base"
done

# Config parse for both files — mount the throwaway cert the bind line expects.
for cfg in haproxy.cfg haproxy-standard.cfg; do
  docker run --rm --pull never --network "$NET" \
    -v "$WORK/$cfg:/usr/local/etc/haproxy/haproxy.cfg:ro" \
    -v "$WORK/certs/sidecar-8443.pem:/usr/local/etc/haproxy/certs/sidecar-8443.pem:ro" \
    "$HAPROXY_IMAGE" haproxy -c -f /usr/local/etc/haproxy/haproxy.cfg \
    || fail "haproxy -c failed for $cfg"
  say "haproxy -c ok: $cfg"
done

cat >"$WORK/sidecar_stub.py" <<'PY'
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"stub":"sidecar"}'
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
ThreadingHTTPServer(("0.0.0.0", 8002), H).serve_forever()
PY

cat >"$WORK/envoy_stub.py" <<'PY'
import os, socket, threading, time, signal
PAUSE = threading.Event()
def serve(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port)); s.listen(64)
    while True:
        c, _ = s.accept()
        def h(c=c):
            try:
                c.settimeout(15)
                buf = b""
                # Read until we have a full request line, honouring mid-stream pause.
                while b"\r\n\r\n" not in buf:
                    while PAUSE.is_set():
                        time.sleep(0.05)
                    chunk = c.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                while PAUSE.is_set():
                    time.sleep(0.05)
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            finally:
                try: c.close()
                except Exception: pass
        threading.Thread(target=h, daemon=True).start()
def handle_usr1(signum, frame):
    PAUSE.set()
def handle_usr2(signum, frame):
    PAUSE.clear()
signal.signal(signal.SIGUSR1, handle_usr1)
signal.signal(signal.SIGUSR2, handle_usr2)
# Envoy exits at once on SIGTERM (`docker stop`); as PID 1 the stub must say so itself.
signal.signal(signal.SIGTERM, lambda *a: os._exit(0))
threading.Thread(target=serve, args=(80,), daemon=True).start()
threading.Thread(target=serve, args=(443,), daemon=True).start()
while True:
    time.sleep(3600)
PY

# Client: open connection BEFORE pause, send half a request, wait across pause, finish.
cat >"$WORK/half_request_client.py" <<'PY'
import socket, sys, time, os
host = os.environ.get("HAPROXY_HOST", "haproxy")
s = socket.create_connection((host, 80), timeout=15)
s.settimeout(15)
# Half request — connection is open before we signal pause.
s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n")
# Tell the harness we are mid-request (write a marker file the outer script can wait on).
open("/work/half_sent", "w").write("1")
# Wait until resume marker appears (pause window).
for _ in range(200):
    if os.path.exists("/work/resume"):
        break
    time.sleep(0.05)
s.sendall(b"Connection: close\r\n\r\n")
data = b""
while True:
    try:
        chunk = s.recv(4096)
    except Exception:
        break
    if not chunk:
        break
    data += chunk
sys.stdout.write(data.decode("latin1", errors="replace"))
PY

docker run -d --name "$TAG-sidecar" --network "$NET" --network-alias sidecar \
  --pull never -v "$WORK/sidecar_stub.py:/stub.py:ro" "$STUB_IMAGE" \
  python /stub.py >/dev/null

docker run -d --name "$TAG-envoy" --network "$NET" --network-alias envoy \
  --network-alias envoy-a --network-alias envoy-b \
  --pull never -v "$WORK/envoy_stub.py:/stub.py:ro" "$STUB_IMAGE" \
  python /stub.py >/dev/null

docker run -d --name "$TAG-haproxy" --network "$NET" --network-alias haproxy \
  --pull never \
  -v "$WORK/haproxy-standard.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro" \
  -v "$WORK/certs/sidecar-8443.pem:/usr/local/etc/haproxy/certs/sidecar-8443.pem:ro" \
  "$HAPROXY_IMAGE" >/dev/null

sleep 2

# --- Envoy dies: :80 answers 503 within 3 s of the death, and keeps answering 503 ---
# QA's client (tools/w2_envoy_stop.sh): one request at a time, each waits for its answer for at
# most 5 s, then 0.2 s pause. It writes "start_ms end_ms code" lines. The time is taken from just
# before the stop/kill command (errs on the long side) to the END of the first request that
# got 503, so a request stuck on the dead Envoy counts in full.
cat >"$WORK/poll_client.py" <<'PY'
import socket, time
while True:
    start = time.time(); code = "none"
    try:
        with socket.create_connection(("haproxy", 80), timeout=5) as c:
            c.settimeout(5)
            c.sendall(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
            head = c.recv(64).split()
            code = head[1].decode() if len(head) > 1 and head[0].startswith(b"HTTP/") else "closed"
    except OSError:
        code = "error"
    print(int(start * 1000), int(time.time() * 1000), code, flush=True)
    time.sleep(0.2)
PY
chmod 644 "$WORK/poll_client.py"
BOUND_MS=3000
worst=0
for how in stop kill stop kill; do
  docker rm -f "$TAG-envoy" "$TAG-client" >/dev/null 2>&1 || true
  docker run -d --name "$TAG-envoy" --network "$NET" --network-alias envoy \
    --network-alias envoy-a --network-alias envoy-b \
    --pull never -v "$WORK/envoy_stub.py:/stub.py:ro" "$STUB_IMAGE" \
    python /stub.py >/dev/null
  sleep 3   # rise 2: HAProxy takes the new Envoy back
  docker run -d --name "$TAG-client" --network "$NET" --pull never -v "$WORK/poll_client.py:/poll_client.py:ro" \
    "$STUB_IMAGE" python /poll_client.py >/dev/null
  sleep "1.$((RANDOM % 9))"   # the death falls anywhere in the health-check cycle
  pre=$(docker logs "$TAG-client" 2>/dev/null | awk '$3 == "200"' | wc -l)
  [[ $pre -ge 1 ]] || fail "$how: no 200 through HAProxy before Envoy ended (setup)"
  t_kill=$(date +%s%3N)
  if [[ $how == stop ]]; then docker stop -t 1 "$TAG-envoy" >/dev/null; else docker kill "$TAG-envoy" >/dev/null; fi
  sleep 9
  log=$(docker logs "$TAG-client" 2>/dev/null | awk -v k="$t_kill" '$2 >= k')
  docker rm -f "$TAG-client" >/dev/null 2>&1 || true
  first=$(awk '$3 == "503" {print $2; exit}' <<<"$log")
  [[ -n $first ]] || fail "$how: no 503 at all within 9 s of the death: $(tr '\n' ' ' <<<"$log" | cut -c1-400)"
  elapsed=$(( first - t_kill ))
  stuck=$(awk -v f="$first" '$2 < f {d = $2 - $1; if (d > m) m = d} END {print m + 0}' <<<"$log")
  after=$(awk -v f="$first" '$2 >= f {print $3}' <<<"$log")
  n503=$(grep -c '^503$' <<<"$after" || true)
  nother=$(grep -vc '^503$' <<<"$after" || true)
  say "$how: first 503 answered ${elapsed} ms after the $how (longest wait of a request before it: ${stuck} ms), then $n503 x 503"
  [[ $elapsed -le $BOUND_MS ]] || fail "$how: first 503 came ${elapsed} ms after the death (limit ${BOUND_MS}): $(tr '\n' ' ' <<<"$log" | cut -c1-400)"
  [[ $n503 -ge 10 && $nother -eq 0 ]] || fail "$how: after the first 503: $n503 x 503 and $nother other answers (want at least 10 and 0)"
  ((elapsed > worst)) && worst=$elapsed
done
say "dead Envoy (2 x docker stop -t 1, 2 x docker kill): worst first 503 after ${worst} ms (limit ${BOUND_MS})"
docker rm -f "$TAG-envoy" >/dev/null 2>&1 || true

# Restart envoy for pause test
docker run -d --name "$TAG-envoy" --network "$NET" --network-alias envoy \
  --network-alias envoy-a --network-alias envoy-b \
  --pull never -v "$WORK/envoy_stub.py:/stub.py:ro" "$STUB_IMAGE" \
  python /stub.py >/dev/null
sleep 2

rm -f "$WORK/half_sent" "$WORK/resume"
# Start client that opens the connection and sends half a request first.
docker run -d --name "$TAG-client" --network "$NET" --pull never \
  -v "$WORK:/work" -e HAPROXY_HOST=haproxy \
  "$STUB_IMAGE" python /work/half_request_client.py >/dev/null

# Wait until half the request is on the wire (connection opened before pause).
for _ in $(seq 1 50); do
  [[ -f $WORK/half_sent ]] && break
  sleep 0.1
done
[[ -f $WORK/half_sent ]] || fail "client never sent the first half of the request"

# Pause Envoy for 2s while the connection stays open, then resume.
docker exec "$TAG-envoy" kill -USR1 1 || docker kill --signal=SIGUSR1 "$TAG-envoy"
sleep 2
docker exec "$TAG-envoy" kill -USR2 1 || docker kill --signal=SIGUSR2 "$TAG-envoy"
touch "$WORK/resume"

# Collect client output.
out=""
for _ in $(seq 1 50); do
  out=$(docker logs "$TAG-client" 2>/dev/null || true)
  [[ -n $out ]] && break
  sleep 0.1
done
echo "$out" | grep -q "ok" || fail "pre-opened connection did not survive 2s Envoy pause (got '${out:-empty}')"
say "2s Envoy pause: pre-opened connection survived"

say "PASS: F-103 live proof"
