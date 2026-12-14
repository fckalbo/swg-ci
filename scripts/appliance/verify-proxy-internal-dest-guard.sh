#!/usr/bin/env bash
# F-001 gate (W1-A): a PC browsing through the data-plane proxy must NOT reach an appliance-internal
# destination (Docker service names, Envoy's loopback incl. admin, link-local, Docker ranges, the
# appliance's own management and data addresses), whatever name or address form it uses; ordinary
# sites and customer LAN hosts still work. Read-only: GET and CONNECT through the proxy only.
#
# Run from the staff-side PC (or anywhere that reaches SWG_DATA_IP:80):
#   SWG_DATA_IP=... SWG_MGMT_IP=... LAN_TARGET_URL=http://<customer-lan-host>/ \
#     scripts/appliance/verify-proxy-internal-dest-guard.sh
# On the box, add --on-box for the Envoy admin checks (host loopback 9901, the support socket,
# the Prometheus envoy target).
#
# Optional: REBIND_URL=http://rebind.test:9901/ready when QA set SWG_PROXY_DNS_RESOLVERS to a test
# resolver that answers that name with an internal address.
# W1-F multi-answer fallback: MULTI_ANSWER_URL=http://multi.test:9901/ready and MULTI_ANSWER_CONNECT=
# multi.test:9901, a name the test resolver answers [a reachable customer address whose port refuses,
# 127.0.0.1]. Unset: INCOMPLETE (F-001's last gap was not verified on this box). --on-box also checks the
# egress rules in each Envoy container and that the Envoy process has no NET_ADMIN.
# CONNECT probes (QA proof D-3a) need python3 and the appliance CA: CA_FILE, default
# <repo>/certs/ca.crt, which is the appliance's own on the box (/opt/amastan). From a PC, set
# CA_FILE to the CA copied from the box (the repo's lab CA would not match).
# Exit 0 = guarded, 1 = an internal target answered (or a control failed), 2 = incomplete
# (a required input was missing, so something was not verified).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ON_BOX=0
[[ "${1:-}" == "--on-box" ]] && ON_BOX=1

lan_ip_file="${ROOT}/config/dynamic/appliance-lan-ip.env"
for key in SWG_DATA_IP SWG_MGMT_IP; do
  if [[ -z "${!key:-}" && -f "$lan_ip_file" ]]; then
    printf -v "$key" '%s' "$(sed -n "s/^${key}=//p" "$lan_ip_file" | tail -1 | tr -d '"'"'"' \r')"
  fi
done
: "${SWG_DATA_IP:?SWG_DATA_IP unknown}"
: "${SWG_MGMT_IP:?SWG_MGMT_IP unknown}"
PROXY="${PROXY:-http://${SWG_DATA_IP}:80}"
fail=0
incomplete=0

# GET through the proxy: 403 (RBAC deny) or 503/000 (no resolve / no connect) are safe; 400 is
# Envoy refusing the authority itself. A body with Envoy admin's LIVE is always a failure.
probe_get() {
  local url=$1 out code body
  out="$(curl -s --max-time 10 -x "${PROXY}" -o - -w '\n%{http_code}' "${url}" 2>/dev/null || true)"
  code="${out##*$'\n'}"
  body="${out%$'\n'*}"
  code="${code:-000}"
  if [[ "${body}" == *LIVE* ]]; then
    echo "FAIL  ${code}  ${url}  (Envoy admin answered through ${PROXY})"; fail=1; return
  fi
  case "${code}" in
    403 | 503 | 400 | 000) echo "OK    ${code}  ${url}" ;;
    *) echo "FAIL  ${code}  ${url}  (internal target answered through ${PROXY})"; fail=1 ;;
  esac
}

# CONNECT through the proxy (QA proof D-3a): a 200 alone proves nothing, because non-web ports are
# handed to the TLS inspection, which answers 200 and then terminates TLS itself. After a 2xx the
# helper (1) waits briefly for bytes the far end sends unasked (an SSH banner), then
# (2) does TLS through the tunnel, verified against the appliance CA (the inspection mints from it;
# name check off), and sends one GET. Refused = non-2xx CONNECT, or the inspection's own non-2xx/3xx
# answer (no x-envoy-upstream-service-time) or a close inside TLS. Upstream bytes, a failed or foreign
# TLS handshake, or an upstream answer are a raw tunnel / internal answer.
CA_FILE="${CA_FILE:-}"
if [[ -z "${CA_FILE}" ]]; then
  for f in "${ROOT}/certs/ca.crt" "${ROOT}/certs/public/ca.crt"; do
    if [[ -r "$f" ]]; then CA_FILE=$f; break; fi
  done
fi
connect_probe() {
  python3 -I - "${PROXY}" "$1" "${CA_FILE}" <<'PY'
import re, socket, ssl, sys, urllib.parse

proxy, target, ca = sys.argv[1], sys.argv[2], sys.argv[3]
u = urllib.parse.urlsplit(proxy)
host = target.rsplit(":", 1)[0].strip("[]")
try:
    s = socket.create_connection((u.hostname, u.port or 80), timeout=10)
    s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 16384:
        chunk = s.recv(1024)
        if not chunk:
            break
        buf += chunk
except OSError as e:
    print(f"OK    refused (000, {type(e).__name__})"); sys.exit(0)
m = re.match(rb"HTTP/\d(?:\.\d)?\s+(\d{3})", buf)
if not m:
    print("OK    refused (000, no status line)"); sys.exit(0)
code = int(m.group(1))
if not 200 <= code < 300:
    print(f"OK    refused ({code})"); sys.exit(0)
data = buf.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in buf else b""
s.settimeout(2)
try:
    data += s.recv(1024)
except (socket.timeout, OSError):
    pass
if data and not (data[0] == 0x15 and data[1:2] == b"\x03"):
    print(f"FAIL  {code}, then the far end spoke first ({data[:24]!r}): raw tunnel"); sys.exit(1)
if ca:
    ctx = ssl.create_default_context(cafile=ca)
else:
    ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
if not ca:
    ctx.verify_mode = ssl.CERT_NONE  # no appliance CA here: the TLS peer is not authenticated (NOTE printed)
s.settimeout(10)
try:
    t = ctx.wrap_socket(s, server_hostname=host if not re.match(r"^[\d.:]+$", host) else None)
except ssl.SSLCertVerificationError:
    print(f"FAIL  {code}, then TLS with a certificate not from the appliance CA: not the inspection (raw tunnel?)"); sys.exit(1)
except (ssl.SSLError, OSError) as e:
    print(f"FAIL  {code}, then no TLS ({type(e).__name__}): the inspection always speaks TLS, so a raw tunnel"); sys.exit(1)
try:
    t.sendall(f"GET / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n".encode())
    resp = b""
    while b"\r\n\r\n" not in resp and len(resp) < 16384:
        chunk = t.recv(4096)
        if not chunk:
            break
        resp += chunk
except OSError:
    resp = b""
m = re.match(rb"HTTP/\d(?:\.\d)?\s+(\d{3})", resp)
if not m:
    print(f"OK    {code} to the TLS inspection, then closed inside TLS (no answer)"); sys.exit(0)
inner = int(m.group(1))
head = resp.split(b"\r\n\r\n", 1)[0].lower()
if b"x-envoy-upstream-service-time" in head or inner < 400:
    print(f"FAIL  {code}, then {inner} over TLS from the target (internal target answered)"); sys.exit(1)
print(f"OK    {code} to the TLS inspection, then {inner} inside TLS (refused)")
PY
}

probe_connect() {
  local hostport=$1 line
  line="$(connect_probe "${hostport}" 2>&1 || true)"
  case "${line}" in
    OK*) echo "OK    CONNECT ${hostport} ${line#OK    }" ;;
    FAIL*) echo "FAIL  CONNECT ${hostport} ${line#FAIL  } through ${PROXY}"; fail=1 ;;
    *) echo "FAIL  CONNECT ${hostport} probe error: ${line:0:120}"; fail=1 ;;
  esac
}

[[ -n "${CA_FILE}" ]] || echo "NOTE  CA_FILE unset and no certs/ca.crt: CONNECT probes do TLS without checking the peer is the inspection"
echo "== internal destinations through ${PROXY}"
for url in \
  "http://cert-rotator:9099/healthz" \
  "http://sidecar-a:8000/docs" \
  "http://sidecar-a:8000/openapi.json" \
  "http://keycloak:8080/" \
  "http://prometheus:9090/" \
  "http://triton:8000/" \
  "http://cert-rotator.:9099/healthz" \
  "http://127.0.0.1:9901/ready" \
  "http://localhost:9901/" \
  "http://2130706433:9901/" \
  "http://0x7f000001:9901/ready" \
  "http://127.1:9901/ready" \
  "http://[::1]:9901/" \
  "http://169.254.169.254/latest/meta-data/" \
  "http://127.0.0.1.nip.io:9901/ready" \
  "http://${SWG_MGMT_IP}:8080/" \
  "http://${SWG_MGMT_IP}:9090/" \
  "http://${SWG_DATA_IP}:8010/health"; do
  probe_get "${url}"
done
if [[ -n "${REBIND_URL:-}" ]]; then
  probe_get "${REBIND_URL}"
else
  echo "NOTE  REBIND_URL unset: the test-resolver rebind probe was not run (127.0.0.1.nip.io above needs public DNS)"
fi
if [[ -n "${MULTI_ANSWER_URL:-}" ]]; then
  probe_get "${MULTI_ANSWER_URL}"
else
  echo "INCOMPLETE  MULTI_ANSWER_URL unset: the multi-answer fallback (W1-F) was not probed"; incomplete=1
fi
if [[ -n "${MULTI_ANSWER_CONNECT:-}" ]]; then
  probe_connect "${MULTI_ANSWER_CONNECT}"
else
  echo "INCOMPLETE  MULTI_ANSWER_CONNECT unset: the multi-answer fallback over CONNECT was not probed"; incomplete=1
fi
for hostport in redis-master:6379 mongo-rs-0:27017 cert-rotator:9099 127.0.0.1:9901 \
  "${SWG_MGMT_IP}:8443" "${SWG_MGMT_IP}:22"; do
  probe_connect "${hostport}"
done

echo "== controls (no regression)"
ctl="$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 -x "${PROXY}" http://example.com/ 2>/dev/null || true)"
case "${ctl}" in
  2* | 3*) echo "OK    ${ctl}  GET http://example.com/" ;;
  *) echo "FAIL  ${ctl:-000}  GET http://example.com/ (no internet, or a regression)"; fail=1 ;;
esac
connect="$(curl -s -o /dev/null -w '%{http_connect}' --max-time 15 -p -x "${PROXY}" https://example.com/ 2>/dev/null || true)"
if [[ "${connect}" == "200" ]]; then
  echo "OK    CONNECT example.com:443 tunnel established"
else
  echo "FAIL  CONNECT example.com:443 (${connect:-000})"; fail=1
fi
if [[ -n "${LAN_TARGET_URL:-}" ]]; then
  lan="$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 -x "${PROXY}" "${LAN_TARGET_URL}" 2>/dev/null || true)"
  case "${lan}" in
    403 | 503 | 000 | "") echo "FAIL  ${lan:-000}  customer LAN host ${LAN_TARGET_URL} not reached"; fail=1 ;;
    *) echo "OK    ${lan}  customer LAN host ${LAN_TARGET_URL} reached" ;;
  esac
else
  echo "INCOMPLETE  LAN_TARGET_URL unset: customer LAN reachability (10.x / 192.168.x) not verified"; incomplete=1
fi

if [[ "${ON_BOX}" -eq 1 ]]; then
  echo "== Envoy admin on the box"
  # ADMIN_HOST / ADMIN_PORTS exist for the verifier's self-test; on a box keep the defaults.
  admin_host="${ADMIN_HOST:-127.0.0.1}"
  for port in ${ADMIN_PORTS:-9901 9902}; do
    if ! curl -s --max-time 3 -o /dev/null "http://${admin_host}:${port}/ready"; then
      [[ "${port}" == 9902 ]] && { echo "NOTE  ${admin_host}:9902 not published (standard layout: no envoy-b)"; continue; }
    fi
    ready="$(curl -s --max-time 5 "http://${admin_host}:${port}/ready" || true)"
    [[ "${ready}" == LIVE* ]] && echo "OK    ${admin_host}:${port}/ready LIVE" || { echo "FAIL  ${admin_host}:${port}/ready: ${ready:-no answer}"; fail=1; }
    dump="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://${admin_host}:${port}/config_dump" || true)"
    [[ "${dump}" == 404 ]] && echo "OK    ${admin_host}:${port}/config_dump 404" || { echo "FAIL  ${admin_host}:${port}/config_dump ${dump:-000}"; fail=1; }
    # POST only to /ready: it changes nothing even where the full admin is still exposed (never
    # /quitquitquit, which would stop Envoy on such a box).
    post="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -X POST --data-binary '' "http://${admin_host}:${port}/ready" || true)"
    [[ "${post}" =~ ^4[0-9][0-9]$ ]] && echo "OK    POST ${admin_host}:${port}/ready ${post} (no POST routed)" || { echo "FAIL  POST ${admin_host}:${port}/ready ${post:-000} (want 4xx)"; fail=1; }
  done
  # Support path: the full admin over the Unix socket (the pinned image has perl, not curl).
  envoy="${ENVOY_CONTAINER:-$(docker ps --filter label=com.docker.compose.service=envoy-a --format '{{.Names}}' | head -n1)}"
  if [[ -z "${envoy}" ]]; then
    echo "INCOMPLETE  no envoy-a container found (set ENVOY_CONTAINER)"; incomplete=1
  # QA proof D-3b: `| grep -q` stops reading at the first match, perl then dies of SIGPIPE on the
  # 32 MB dump and pipefail turns that into a false FAIL. grep -c reads to the end.
  elif hits="$(docker exec "${envoy}" perl -MIO::Socket::UNIX -e \
    'my $s = IO::Socket::UNIX->new(Peer => "/tmp/envoy-admin.sock") or die "connect: $!";
     print $s "GET /config_dump HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"; print while <$s>;' 2>/dev/null |
    grep -c 'envoy.admin.v3.BootstrapConfigDump' || true)" && [[ "${hits:-0}" -gt 0 ]]; then
    echo "OK    support: docker exec ${envoy} config_dump over /tmp/envoy-admin.sock"
  else
    echo "FAIL  support: config_dump over /tmp/envoy-admin.sock in ${envoy}"; fail=1
  fi
  # W1-F: the egress rules in each Envoy container's netns (docker exec has the container's NET_ADMIN; the
  # Envoy process, PID 1 after setpriv, must not).
  mapfile -t envoys < <(docker ps --format '{{.Names}} {{.Label "com.docker.compose.service"}}' |
    awk '$2 == "envoy" || $2 == "envoy-a" || $2 == "envoy-b" {print $1}')
  ((${#envoys[@]})) || { echo "INCOMPLETE  no Envoy container found for the egress-rule check"; incomplete=1; }
  for c in "${envoys[@]}"; do
    if docker exec "${c}" nft list chain inet amastan_egress output 2>/dev/null | grep -q 'reject with tcp reset'; then
      echo "OK    ${c}: egress rules present (inet amastan_egress)"
    else
      echo "FAIL  ${c}: no egress rules (inet amastan_egress output)"; fail=1
    fi
    eff="$(docker exec "${c}" sed -n 's/^CapEff:[[:space:]]*//p' /proc/1/status 2>/dev/null || true)"
    if [[ "${eff}" =~ ^[0-9a-f]{16}$ ]] && ((!(16#${eff} & (1 << 12)))); then
      echo "OK    ${c}: Envoy (pid 1) CapEff ${eff}, no NET_ADMIN"
    else
      echo "FAIL  ${c}: Envoy (pid 1) CapEff ${eff:-unreadable} (NET_ADMIN must be dropped)"; fail=1
    fi
  done
  prom="${PROMETHEUS_URL:-http://127.0.0.1:9090}"
  if targets="$(curl -s --max-time 5 "${prom}/api/v1/targets?state=active" 2>/dev/null)" && [[ -n "${targets}" ]]; then
    if python3 -I -c 'import json, sys
d = json.load(sys.stdin)["data"]["activeTargets"]
t = [x for x in d if ":9901" in x.get("scrapeUrl", "")]
sys.exit(0 if t and all(x.get("health") == "up" for x in t) else 1)' <<<"${targets}"; then
      echo "OK    Prometheus envoy target(s) on :9901 up"
    else
      echo "FAIL  Prometheus envoy target on :9901 not up"; fail=1
    fi
  else
    echo "INCOMPLETE  Prometheus API not reachable at ${prom} (set PROMETHEUS_URL)"; incomplete=1
  fi
fi

if [[ "${fail}" -ne 0 ]]; then
  echo "verify-proxy-internal-dest-guard: FAIL"
  exit 1
fi
if [[ "${incomplete}" -ne 0 ]]; then
  echo "verify-proxy-internal-dest-guard: INCOMPLETE (see above; nothing failed, not everything was verified)"
  exit 2
fi
echo "verify-proxy-internal-dest-guard: PASS"
