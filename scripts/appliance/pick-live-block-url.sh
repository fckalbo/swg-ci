#!/usr/bin/env bash
# ForceCommand-safe: print one live HTTP URL that the data-plane proxy 403s.
# Prefers a real hostname already on the tenant blocklist (not qa-block-*.test).
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
PROXY="${PROXY:-http://192.168.122.79:80}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"

ADMIN_JWT="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub "pick-live-block-url" --tenant_id global --roles policy_editor,admin,auditor \
  --audience swg-admin-api --private_key_path "${JWT_KEY}" 2>/dev/null | tail -n1)"
[[ -n "${ADMIN_JWT}" ]] || { echo "FAIL: admin JWT mint failed" >&2; exit 1; }

TMP="$(mktemp)"
trap 'rm -f "${TMP}"' EXIT
curl -sS --max-time 20 -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
  "${SIDECAR}/admin/blocklist?page=1&page_size=100" >"${TMP}" || true

python3 - "${TMP}" <<'PY'
import json, sys
path = sys.argv[1]
try:
    data = json.load(open(path))
except Exception as e:
    print("FACT parse=error", e)
    raise SystemExit(0)
items = data.get("domains") or data.get("items") or []
print("FACT blocklist_n=%s" % len(items))
for it in items:
    if isinstance(it, str):
        d = it
    elif isinstance(it, dict):
        d = it.get("domain") or it.get("host") or it.get("name") or ""
    else:
        continue
    d = str(d).strip().lower().split("/")[0]
    if not d or "." not in d:
        continue
    if d.endswith(".invalid") or d.endswith(".test") or d.startswith("qa-block-"):
        continue
    if d in ("example.com", "example.net", "example.org", "localhost"):
        continue
    print("CANDIDATE\t" + d)
PY

found=""
tries=0
while IFS= read -r line; do
  case "${line}" in
    CANDIDATE$'\t'*)
      dom="${line#*$'\t'}"
      : >/tmp/swg-pick-block.body
      code="$(curl -sS -o /tmp/swg-pick-block.body -w '%{http_code}' --connect-timeout 5 --max-time 12 \
        -x "${PROXY}" -H "Host: ${dom}" "http://${dom}/" || echo 000)"
      title="$(tr '\n' ' ' </tmp/swg-pick-block.body 2>/dev/null | sed -n 's/.*<title>\([^<]*\)<\/title>.*/\1/p' | head -1 || true)"
      tries=$((tries + 1))
      echo "FACT try n=${tries} host=${dom} http=${code} title=${title}"
      if [[ "${code}" == "403" ]]; then
        found="http://${dom}/"
        break
      fi
      if [[ "${tries}" -ge 20 ]]; then
        echo "FACT stop_after=20"
        break
      fi
      ;;
  esac
done < <(python3 - "${TMP}" <<'PY'
import json, sys
path = sys.argv[1]
try:
    data = json.load(open(path))
except Exception:
    raise SystemExit(0)
items = data.get("domains") or data.get("items") or []
for it in items:
    if isinstance(it, str):
        d = it
    elif isinstance(it, dict):
        d = it.get("domain") or it.get("host") or it.get("name") or ""
    else:
        continue
    d = str(d).strip().lower().split("/")[0]
    if not d or "." not in d:
        continue
    if d.endswith(".invalid") or d.endswith(".test") or d.startswith("qa-block-"):
        continue
    if d in ("example.com", "example.net", "example.org", "localhost"):
        continue
    print("CANDIDATE\t" + d)
PY
)

if [[ -z "${found}" ]]; then
  echo "FAIL: no live 403 among first blocklist page (not a missing stack — feed may be suffix-only)" >&2
  exit 1
fi
echo "BLOCK_URL=${found}"
echo "PICK_DONE"
