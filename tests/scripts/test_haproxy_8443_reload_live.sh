#!/usr/bin/env bash
# W2-PF11 live proof: after a CA activation the certificate manager rewrites certs/sidecar-8443.pem
# IN PLACE and the root-side step reloads HAProxy (SIGUSR2 to its master; the official image runs
# master-worker). With the product's HAProxy config and the pinned image:
#   - a rewritten file alone changes nothing (HAProxy reads it at start or reload);
#   - after USR2, new :8443 connections get the new certificate, from the same container (no
#     restart);
#   - a connection opened before the reload still gets its answer (no session cut).
# A renamed new file (what the activation did before) is NOT seen through the file mount: shown
# too, as the reason for the in-place write.
#
# Not run in cloud CI. Proof host: AMASTAN_REQUIRE_LIVE=1 tests/scripts/test_haproxy_8443_reload_live.sh
set -euo pipefail

if [[ "${AMASTAN_REQUIRE_LIVE:-}" != "1" ]]; then
  echo "SKIP: set AMASTAN_REQUIRE_LIVE=1 to run this live HAProxy proof"
  exit 0
fi
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HAPROXY_IMAGE="haproxy:2.9@sha256:81506628494800519f82caf4128cb693df21ee5f38fca467224fcff508d537de"
STUB_IMAGE="${W1G_STUB_IMAGE:-python:3.12-alpine}"
TAG="pf11-8443-$$"
WORK="$(mktemp -d)"
NET=""
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
say() { printf '%s\n' "$*"; }
cleanup() {
  local c
  for c in haproxy sidecar envoy client; do docker rm -f "$TAG-$c" >/dev/null 2>&1 || true; done
  [[ -n $NET ]] && docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
docker image inspect "$HAPROXY_IMAGE" >/dev/null 2>&1 || fail "pinned $HAPROXY_IMAGE not in the local store (--pull never)"
docker image inspect "$STUB_IMAGE" >/dev/null 2>&1 || fail "stub image $STUB_IMAGE not in the local store"
for _ in 1 2 3 4 5 6 7 8; do
  if docker network create --driver bridge --subnet "10.213.$((RANDOM % 250 + 1)).0/24" "$TAG" >/dev/null 2>&1; then NET="$TAG"; break; fi
done
[[ -n $NET ]] || fail "could not create a private network in 10.213.0.0/16"

mkdir -p "$WORK/certs"
issue() { # issue NAME: a CA and a :8443 leaf (key + chain) signed by it
  local n=$1
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/$n-ca.key" -out "$WORK/$n-ca.crt" -days 2 \
    -subj "/CN=$n CA" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
  openssl req -new -newkey rsa:2048 -nodes -keyout "$WORK/$n.key" -subj /CN=sidecar -out "$WORK/$n.csr" 2>/dev/null
  printf 'subjectAltName=DNS:haproxy\n' >"$WORK/$n.ext"
  openssl x509 -req -in "$WORK/$n.csr" -CA "$WORK/$n-ca.crt" -CAkey "$WORK/$n-ca.key" -set_serial "0x$(openssl rand -hex 8)" \
    -days 2 -extfile "$WORK/$n.ext" -out "$WORK/$n.crt" 2>/dev/null
  cat "$WORK/$n.key" "$WORK/$n.crt" "$WORK/$n-ca.crt" >"$WORK/$n.pem"
}
issue old; issue new
cp "$WORK/old.pem" "$WORK/certs/sidecar-8443.pem"; chmod 0644 "$WORK/certs/sidecar-8443.pem"
fp() { openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2; }
OLD_FP=$(fp "$WORK/old.crt"); NEW_FP=$(fp "$WORK/new.crt")

sed -e '/^[[:space:]]*daemon$/d' -e 's/envoy-a/envoy/g' -e 's/sidecar-a/sidecar/g' \
  "$REPO_ROOT/config/haproxy/haproxy-standard.cfg" >"$WORK/haproxy.cfg"
cat >"$WORK/sidecar.py" <<'PY'
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        body = b"ok"
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
ThreadingHTTPServer(("0.0.0.0", 8002), H).serve_forever()
PY
# Client: prints the served leaf's SHA-256 fingerprint for a new connection ("new"), or holds one
# connection open across the reload and then asks it for /health ("held").
cat >"$WORK/client.py" <<'PY'
import hashlib, os, socket, ssl, sys, time
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def conn():
    s = ctx.wrap_socket(socket.create_connection(("haproxy", 8443), timeout=10), server_hostname="haproxy")
    return s
def fp(s):
    d = hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest().upper()
    return ":".join(d[i:i+2] for i in range(0, len(d), 2))
if sys.argv[1] == "new":
    s = conn(); print(fp(s)); s.close()
else:
    s = conn(); print("HELD", fp(s), flush=True)
    while not os.path.exists("/work/go"): time.sleep(0.1)
    s.sendall(b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    data = b""
    while True:
        chunk = s.recv(4096)
        if not chunk: break
        data += chunk
    print("ANSWER", data.split(b"\r\n", 1)[0].decode(), flush=True)
PY
chmod 0644 "$WORK"/*.py "$WORK/haproxy.cfg"
docker run -d --name "$TAG-sidecar" --network "$NET" --network-alias sidecar --pull never \
  -v "$WORK/sidecar.py:/s.py:ro" "$STUB_IMAGE" python /s.py >/dev/null
docker run -d --name "$TAG-envoy" --network "$NET" --network-alias envoy --pull never "$STUB_IMAGE" sleep 600 >/dev/null
docker run -d --name "$TAG-haproxy" --network "$NET" --network-alias haproxy --pull never \
  -v "$WORK/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro" \
  -v "$WORK/certs/sidecar-8443.pem:/usr/local/etc/haproxy/certs/sidecar-8443.pem:ro" \
  "$HAPROXY_IMAGE" >/dev/null
sleep 3
served() { docker run --rm --network "$NET" --pull never -v "$WORK/client.py:/c.py:ro" "$STUB_IMAGE" python /c.py new; }
started=$(docker inspect -f '{{.State.StartedAt}}' "$TAG-haproxy")
[[ $(served) == "$OLD_FP" ]] || fail "fixture: HAProxy does not serve the old leaf"

# A renamed new file is not seen through the file mount, even after a reload.
cp "$WORK/new.pem" "$WORK/certs/.renamed"; chmod 0644 "$WORK/certs/.renamed"; mv "$WORK/certs/.renamed" "$WORK/certs/sidecar-8443.pem"
docker kill -s USR2 "$TAG-haproxy" >/dev/null; sleep 2
[[ $(served) == "$OLD_FP" ]] || fail "a renamed file reached HAProxy through its file mount (unexpected)"
say "a renamed new file stays invisible to HAProxy's file mount: in-place write needed"
docker rm -f "$TAG-haproxy" >/dev/null
cp "$WORK/old.pem" "$WORK/certs/sidecar-8443.pem"
docker run -d --name "$TAG-haproxy" --network "$NET" --network-alias haproxy --pull never \
  -v "$WORK/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro" \
  -v "$WORK/certs/sidecar-8443.pem:/usr/local/etc/haproxy/certs/sidecar-8443.pem:ro" \
  "$HAPROXY_IMAGE" >/dev/null
sleep 3
started=$(docker inspect -f '{{.State.StartedAt}}' "$TAG-haproxy")
[[ $(served) == "$OLD_FP" ]] || fail "fixture: HAProxy does not serve the old leaf (second start)"

# A connection opened before the change, held across the reload.
rm -f "$WORK/go"
docker run -d --name "$TAG-client" --network "$NET" --pull never -v "$WORK:/work" "$STUB_IMAGE" python /work/client.py held >/dev/null
for _ in $(seq 1 50); do docker logs "$TAG-client" 2>/dev/null | grep -q '^HELD' && break; sleep 0.1; done
docker logs "$TAG-client" 2>/dev/null | grep -q "^HELD $OLD_FP" || fail "held connection not on the old leaf"

# In-place rewrite (what the certificate manager does): nothing changes until the reload.
cat "$WORK/new.pem" >"$WORK/certs/sidecar-8443.pem"
[[ $(served) == "$OLD_FP" ]] || fail "HAProxy changed its leaf without a reload"
docker kill -s USR2 "$TAG-haproxy" >/dev/null
sleep 2
got=$(served)
[[ $got == "$NEW_FP" ]] || fail "after the reload HAProxy serves $got, not the new leaf $NEW_FP"
[[ $(docker inspect -f '{{.State.StartedAt}}' "$TAG-haproxy") == "$started" ]] || fail "HAProxy was restarted, not reloaded"
touch "$WORK/go"
for _ in $(seq 1 50); do docker logs "$TAG-client" 2>/dev/null | grep -q '^ANSWER' && break; sleep 0.1; done
ans=$(docker logs "$TAG-client" 2>/dev/null | grep '^ANSWER' || true)
[[ $ans == "ANSWER HTTP/1.1 200 OK" ]] || fail "the connection opened before the reload did not get its answer: '${ans:-none}'"
say "in-place rewrite + USR2: new connections get the new leaf, same container, the held connection answered 200"
say "PASS: :8443 follows a CA activation with a reload"
