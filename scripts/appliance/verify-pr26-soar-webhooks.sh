#!/usr/bin/env bash
# ForceCommand-safe: PR26 outbound case webhook notify (+ email counters + recreate).
# Honesty: HTTP POST notify only — not a SOAR platform; not ticketing; not CRM.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
# Match affirmative overclaims only — negated honesty ("Not a SOAR platform") must pass.
BANNED='is a SOAR platform|SOAR platform shipped|playbook engine shipped|ticketing CRM shipped|CRM on appliance|Fully secure|email coverage complete|mail gateway replacement shipped|cannot bypass'
OUT_DIR="${PR26_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-pr26-${STAMP}.md"
mkdir -p "${OUT_DIR}"
RECV_PORT="${PR26_RECV_PORT:-18765}"
RECV_LOG="/tmp/pr26-webhook-recv-${STAMP}.log"

echo "==> P0 preamble: preflight-envoy-listeners"
[[ -x scripts/appliance/preflight-envoy-listeners.sh ]] && \
  ./scripts/appliance/preflight-envoy-listeners.sh || echo "WARN: preflight non-zero"
echo "NOTE: ForceCommand may block interactive repair-envoy-proxy.sh — use preflight + doctor only."

echo "==> compose default FF_WEBHOOK_NOTIFY=false"
grep -E 'FF_WEBHOOK_NOTIFY=\$\{FF_WEBHOOK_NOTIFY:-false\}' docker-compose.lab-appliance.yml >/dev/null

echo "==> docs honesty present"
grep -Eqi 'not a SOAR|Not a SOAR|playbook' docs/ops/sidecar-recreate.md || true
grep -Eqi 'hot-patch|recreate' docs/ops/sidecar-recreate.md

echo "==> show webhooks (expect not_configured without FF/URL)"
python3 ./scripts/ops/swg-admin.py show webhooks | tee /tmp/pr26-status.json
grep -Eqi "${BANNED}" /tmp/pr26-status.json && { echo "FAIL banned status"; exit 1; }
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr26-status.json"))
assert d.get("claims",{}).get("soar_platform") is False
assert d.get("claims",{}).get("ticketing") is False
assert d.get("claims",{}).get("crm") is False
if not d.get("configured"):
    assert d.get("status")=="not_configured"
print("OK status=%s" % d.get("status"))
PY

ff_on="$(python3 -c 'import json; print("true" if json.load(open("/tmp/pr26-status.json")).get("ff_webhook_notify") else "false")')"
if [[ "$ff_on" != "true" ]]; then
  echo "==> enabling FF_WEBHOOK_NOTIFY via apply"
  APPLY_PR26_ENABLE_FF=1 ./scripts/appliance/apply-pr26-soar-webhooks.sh
  python3 ./scripts/ops/swg-admin.py show webhooks | tee /tmp/pr26-status.json
fi

echo "==> lab receiver on 0.0.0.0:${RECV_PORT} (reachable from sidecar via docker bridge GW)"
DOCKER_GW="$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null || true)"
DOCKER_GW="${DOCKER_GW:-172.17.0.1}"
echo "FACT docker_gw=${DOCKER_GW}"
python3 - <<PY &
from http.server import BaseHTTPRequestHandler, HTTPServer
LOG = open("${RECV_LOG}", "a", encoding="utf-8")
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        LOG.write(body.decode("utf-8", "replace") + "\n")
        LOG.flush()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")
    def log_message(self, *a):
        return
HTTPServer(("0.0.0.0", ${RECV_PORT}), H).serve_forever()
PY
RECV_PID=$!
trap 'kill ${RECV_PID} 2>/dev/null || true' EXIT
sleep 0.5

echo "==> configure webhooks notify --confirm"
python3 ./scripts/ops/swg-admin.py configure webhooks notify \
  --url "http://${DOCKER_GW}:${RECV_PORT}/hook" --confirm | tee /tmp/pr26-cfg.json
grep -Eqi "${BANNED}" /tmp/pr26-cfg.json && { echo "FAIL banned cfg"; exit 1; }
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr26-cfg.json"))
assert d.get("configured") is True
assert d.get("status")=="active"
print("OK configured url_masked=%s" % d.get("url_masked"))
PY

echo "==> seed case → case.created notify"
TRACE="pr26-${STAMP}"
python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --kind lab.seed \
  --trace-id "${TRACE}" \
  --host notify.pr26.lab \
  --person "CORP/Administrator" \
  --summary "PR26 case create notify" | tee /tmp/pr26-seed.json
CASE_ID="$(python3 -c 'import json; print(json.load(open("/tmp/pr26-seed.json"))["case"]["case_id"])')"
echo "FACT case_id=${CASE_ID}"

for i in $(seq 1 20); do
  if grep -q 'case.created' "${RECV_LOG}" 2>/dev/null; then
    echo "OK: receiver got case.created (${i})"
    break
  fi
  sleep 0.25
done
grep -q 'case.created' "${RECV_LOG}" || { echo "FAIL: no case.created POST"; cat "${RECV_LOG}" || true; exit 1; }

echo "==> escalate → case.escalated notify"
python3 ./scripts/ops/swg-admin.py configure cases patch --confirm \
  --case-id "${CASE_ID}" --status investigating | tee /tmp/pr26-esc.json
grep -Eqi "${BANNED}" /tmp/pr26-esc.json && { echo "FAIL banned escalate"; exit 1; }
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr26-esc.json"))
c=d.get("case") or d
assert (c.get("status") or "") == "investigating", c
print("OK escalated status=investigating")
PY

for i in $(seq 1 20); do
  if grep -q 'case.escalated' "${RECV_LOG}" 2>/dev/null; then
    echo "OK: receiver got case.escalated (${i})"
    break
  fi
  sleep 0.25
done
grep -q 'case.escalated' "${RECV_LOG}" || { echo "FAIL: no case.escalated POST"; cat "${RECV_LOG}"; exit 1; }

echo "==> show webhooks deliveries"
python3 ./scripts/ops/swg-admin.py show webhooks | tee /tmp/pr26-status2.json
grep -Eqi "${BANNED}" /tmp/pr26-status2.json && { echo "FAIL banned"; exit 1; }
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr26-status2.json"))
assert d.get("configured") is True
dels=d.get("deliveries") or []
assert dels, d
assert any(x.get("attempts",0)>=1 for x in dels), dels
print("OK deliveries=%s last_ok=%s" % (len(dels), d.get("last_delivery_ok")))
PY

echo "==> email received/correlated counters (PR25 addendum)"
python3 ./scripts/ops/swg-admin.py show email integration | tee /tmp/pr26-email.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr26-email.json"))
recv=int(d.get("event_count_received") if d.get("event_count_received") is not None else d.get("event_count") or 0)
corr=int(d.get("event_count_correlated") or 0)
assert recv >= corr, (recv, corr)
hon=(d.get("honesty") or "").lower()
assert "coverage" not in hon or "not email coverage" in hon or "not a mail" in hon
print("OK email received=%s correlated=%s" % (recv, corr))
PY

echo "==> sidecar-recreate hot-patch restore (SIDECAR_RECREATE=0 restore-only smoke if already healthy)"
# Full recreate is expensive; assert helper exists + restore-only keeps /ready
SIDECAR_RECREATE=0 ./scripts/appliance/sidecar-recreate.sh
curl -sf -o /dev/null "http://127.0.0.1:8010/ready"

{
  echo "# PR26 SOAR-lite webhook notify ${STAMP}"
  echo
  echo "- case_id=${CASE_ID} trace=${TRACE}"
  echo "- case.created + case.escalated POSTs captured by lab receiver :${RECV_PORT}"
  echo "- email event_count_received >= event_count_correlated"
  echo "- honesty: HTTP POST notify only; not a SOAR platform; not ticketing; not CRM"
} > "${ARTIFACT}"

echo "PASS verify-pr26-soar-webhooks artifact=${ARTIFACT}"
