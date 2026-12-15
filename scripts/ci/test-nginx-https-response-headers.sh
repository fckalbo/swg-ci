#!/usr/bin/env bash
# Render HTTPS nginx config inside nginx:1.27-alpine, run a throwaway TLS listener, prove HSTS+CSP.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "${WORKDIR}"; docker rm -f swg-nginx-https-probe >/dev/null 2>&1 || sudo docker rm -f swg-nginx-https-probe >/dev/null 2>&1 || true' EXIT

# Under AMASTAN_REQUIRE_LIVE=1 a missing docker CLI *or* unusable daemon/runtime is FAIL
# (plain message, non-zero). Without the gate, missing CLI stays soft-SKIP exit 0.
if ! command -v docker >/dev/null 2>&1; then
  if [[ "${AMASTAN_REQUIRE_LIVE:-}" == "1" ]]; then
    echo "FAIL: AMASTAN_REQUIRE_LIVE=1 but docker is not available" >&2
    exit 1
  fi
  echo "SKIP: docker not available"
  exit 0
fi
if docker info >/dev/null 2>&1; then
  DOCKER=(docker)
elif command -v sudo >/dev/null 2>&1 && sudo -n docker info >/dev/null 2>&1; then
  DOCKER=(sudo docker)
elif [[ "${AMASTAN_REQUIRE_LIVE:-}" == "1" ]]; then
  echo "FAIL: AMASTAN_REQUIRE_LIVE=1 but docker daemon/container runtime is not available" >&2
  exit 1
else
  # Keep prior non-gate behaviour: prefer sudo docker and let later commands surface errors.
  DOCKER=(sudo docker)
fi

python3 - <<'PY' "${WORKDIR}" "${ROOT}"
import sys
from pathlib import Path

work, root = Path(sys.argv[1]), Path(sys.argv[2])
certs = work / "certs"
conf = work / "conf"
html = work / "html"
for p in (certs, conf, html):
    p.mkdir()
sys.path.insert(0, str(root / "scripts" / "runtime"))
from certmgmt.crypto import generate_ca_pem, issue_leaf_pem  # noqa: E402

ca_pem, ca_key = generate_ca_pem("Header Probe CA", key_size=2048)
ca_cert = certs / "ca.crt"
ca_cert.write_text(ca_pem, encoding="utf-8")
(ca_cert.parent / "ca.key").write_text(ca_key, encoding="utf-8")
leaf_pem, leaf_key = issue_leaf_pem(
    "127.0.0.1", ca_cert, ca_cert.parent / "ca.key", ip_sans=["127.0.0.1"], validity_days=30
)
(certs / "admin-ui.crt").write_text(leaf_pem, encoding="utf-8")
(certs / "admin-ui.key").write_text(leaf_key, encoding="utf-8")
(html / "index.html").write_text("<!doctype html><title>probe</title>", encoding="utf-8")
(html / "config.json").write_text('{"oidcAuthority":"https://127.0.0.1:18443/realms/ai-swg"}', encoding="utf-8")
conf.mkdir(exist_ok=True)
PY

"${DOCKER[@]}" run --rm \
  -v "${ROOT}/admin-ui:/admin-ui:ro" \
  -v "${WORKDIR}:/work" \
  -e ADMIN_UI_SCHEME=https \
  -e SWG_MGMT_IP=127.0.0.1 \
  -e ADMIN_UI_NGINX_TEMPLATE_DIR=/admin-ui \
  -e ADMIN_UI_NGINX_CONF_DIR=/work/conf \
  -e ADMIN_UI_HTML_DIR=/work/html \
  -e ADMIN_UI_CERT_PATH=/work/certs/admin-ui.crt \
  -e ADMIN_UI_KEY_PATH=/work/certs/admin-ui.key \
  -e ADMIN_UI_HSTS_MAX_AGE=86400 \
  nginx:1.27-alpine \
  sh -ec '
    apk add --no-cache gettext openssl >/dev/null
    sh /admin-ui/docker-entrypoint.sh true
  '

sed "s/listen 8443/listen 18443/" "${WORKDIR}/conf/default.conf" >"${WORKDIR}/conf/default.conf.ported"
mv "${WORKDIR}/conf/default.conf.ported" "${WORKDIR}/conf/default.conf"

"${DOCKER[@]}" rm -f swg-nginx-https-probe >/dev/null 2>&1 || true
"${DOCKER[@]}" run -d --name swg-nginx-https-probe \
  -p 127.0.0.1:18443:18443 \
  -v "${WORKDIR}/conf/default.conf:/etc/nginx/conf.d/default.conf:ro" \
  -v "${WORKDIR}/conf/security-headers.inc:/etc/nginx/conf.d/security-headers.inc:ro" \
  -v "${WORKDIR}/conf/security-csp-default.inc:/etc/nginx/conf.d/security-csp-default.inc:ro" \
  -v "${WORKDIR}/html:/usr/share/nginx/html:ro" \
  -v "${WORKDIR}/certs:/certs:ro" \
  nginx:1.27-alpine >/dev/null
sleep 1

for path in / /index.html /config.json; do
  headers="$(curl -skI --max-time 5 "https://127.0.0.1:18443${path}")"
  echo "== ${path}"
  printf '%s\n' "${headers}" | tr -d '\r' | grep -iE '^(HTTP/|Strict-Transport-Security:|Content-Security-Policy:)'
  printf '%s' "${headers}" | grep -qi 'Strict-Transport-Security:' || exit 1
  printf '%s' "${headers}" | grep -qi 'Content-Security-Policy:' || exit 1
done

echo "OK: HSTS and CSP present on /, /index.html, /config.json"
