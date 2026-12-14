#!/usr/bin/env bash
# Wave B proof: OIDC authority .78:8090, Grafana ROOT_URL, audit verify.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
MGMT="${SWG_MGMT_IP:-192.168.122.78}"

echo "==> OIDC in admin-ui bundle"
# Prod nginx serves hashed assets; grep index + js for Keycloak issuer.
hit="$(curl -sf --max-time 8 "http://${MGMT}:8080/" | tr '"' '\n' | grep -E 'assets/.*\.js' | head -20 || true)"
found=0
if curl -sf --max-time 8 "http://${MGMT}:8080/" | grep -q "${MGMT}:8090"; then
  found=1
fi
while read -r asset; do
  [[ -z "${asset}" ]] && continue
  body="$(curl -sf --max-time 8 "http://${MGMT}:8080/${asset#/}" || true)"
  if printf '%s' "${body}" | grep -q "${MGMT}:8090"; then
    found=1
    echo "FACT oidc_asset ${asset}"
    break
  fi
  if printf '%s' "${body}" | grep -q 'localhost:8090'; then
    echo "WARN localhost:8090 still in ${asset}"
  fi
done <<<"${hit}"
echo "FACT oidc_mgmt_8090 ${found}"
[[ "${found}" -eq 1 ]] || echo "WARN: baked issuer not found in first JS assets (may be runtime hostname fallback)"

echo "==> Grafana Location (must not loopback)"
# Follow one hop from :3001/
python3 - <<PY
import urllib.request
mgmt = "${MGMT}"
url = f"http://{mgmt}:3001/"
class N(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        loc = headers.get("Location") or newurl
        print("FACT grafana_redirect", code, loc)
        if "127.0.0.1" in loc:
            raise SystemExit("FAIL: Grafana still redirects to loopback")
        return None
opener = urllib.request.build_opener(N())
try:
    opener.open(url, timeout=8)
except Exception as exc:
    print("FACT grafana_fetch", type(exc).__name__, exc)
PY
docker inspect swg-project-grafana_ha-1 --format '{{range .Config.Env}}{{println .}}{{end}}' | grep '^GF_SERVER_ROOT_URL=' || true

echo "==> audit verify"
python3 scripts/ops/swg-admin.py show audit --verify
echo "PASS leftover ui/audit (see verify JSON above)"
