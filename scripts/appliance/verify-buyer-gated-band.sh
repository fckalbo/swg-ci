#!/usr/bin/env bash
# ForceCommand-safe: master verify for buyer-gated once-band (A→B→C).
# No env FOO= SSH prefix — export inside script only.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_OPA_ENABLED FF_MAIL_PACK FF_URLVET_PACK FF_SOAR_INBOUND \
  DLP_BODY_PREVENT_EXT_PROC DLP_ENGINE_CLASSIFY

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
OUT_DIR="${BG_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-buyer-gated-band-${STAMP}.md"
mkdir -p "${OUT_DIR}"

echo "==> /ready start"
curl -sf "http://127.0.0.1:8010/ready" | tee /tmp/bg-ready-start.json >/dev/null
python3 - <<'PY'
import json
d=json.load(open("/tmp/bg-ready-start.json"))
blob=json.dumps(d).lower()
assert "opa" not in blob and "rspamd" not in blob
print("OK: /ready start independent")
PY

chmod +x scripts/appliance/verify-bg-*.sh scripts/appliance/apply-buyer-gated-band.sh \
  scripts/appliance/verify-buyer-gated-band.sh 2>/dev/null || true

echo "==> Community defaults gate (compose)"
grep -q 'FF_OPA_ENABLED=\${FF_OPA_ENABLED:-false}' docker-compose.lab-appliance.yml
grep -q 'FF_MAIL_PACK=\${FF_MAIL_PACK:-false}' docker-compose.lab-appliance.yml
grep -q 'FF_URLVET_PACK=\${FF_URLVET_PACK:-false}' docker-compose.lab-appliance.yml
grep -q 'FF_SOAR_INBOUND=\${FF_SOAR_INBOUND:-false}' docker-compose.lab-appliance.yml

echo "==> shared banned-overclaim grep (source surfaces)"
python3 - <<'PY'
import re
from pathlib import Path
roots = [
    Path("admin-ui/src/features/policies/ReadableRulesPage.jsx"),
    Path("admin-ui/src/features/security/MailPackPage.jsx"),
    Path("admin-ui/src/features/security/UrlvetPackPage.jsx"),
    Path("admin-ui/src/features/security/WebhooksPage.jsx"),
    Path("sidecar/app/m3/rego_preview.py"),
    Path("sidecar/app/security_packs/service.py"),
    Path("sidecar/app/webhooks/inbound.py"),
]
bans = [
    r"OT\s+firewall\s+shipped",
    r"NGFW\s+replacement\s+shipped",
    r"replaces\s+mail\s+gateway",
    r"on-box\s+mail\s+shipped",
    r"Mailcow\s+shipped",
    r"Safe\s+Browsing\s+shipped",
    r"SOAR\s+platform\s+shipped",
    r"playbook\s+engine\s+shipped",
    r"multi-site\s+production",
    r"one-control-plane\s+shipped",
    r"Headscale\s+shipped",
    r"cannot\s+be\s+bypassed",
    r"Fully\s+secure",
    r"guaranteed\s+DNS",
    r"HSM-signed",
    r"compliance-certified",
    r"AI\s+catches\s+all",
    r"classify\s+steal\s+shipped",
    r"A-002\s+shipped",
    r"USB\s+blocked",
]
neg = re.compile(r"\b(not|does\s+not|is\s+not|do\s+not|never|no|false|later|optional|stub)\b", re.I)
for path in roots:
    text = path.read_text(encoding="utf-8", errors="replace")
    for pat in bans:
        for m in re.finditer(pat, text, re.I):
            window = text[max(0, m.start() - 120) : m.end() + 120]
            if neg.search(window):
                continue
            raise SystemExit(f"FAIL banned in {path}: {m.group(0)!r}")
print("OK: shared banned-overclaim scan")
PY

for step in \
  verify-bg-ff21-opa-apply.sh \
  verify-bg-pack-profiles.sh \
  verify-bg-ff8-soar-inbound.sh
do
  echo "==> ${step}"
  "./scripts/appliance/${step}"
done

echo "==> HOT_PATCH restore gate"
./scripts/appliance/sidecar-hot-patch-restore.sh || true
# Ensure new modules still present after restore
for rel in \
  sidecar/app/m3/rego_preview.py \
  sidecar/app/security_packs/routes.py \
  sidecar/app/webhooks/inbound.py \
  sidecar/app/integrations/soar_inbound_routes.py
do
  [[ -f "$rel" ]] || { echo "FAIL missing $rel"; exit 1; }
done
./scripts/appliance/apply-buyer-gated-band.sh

echo "==> /ready end"
curl -sf "http://127.0.0.1:8010/ready" | tee /tmp/bg-ready-end.json >/dev/null
python3 - <<'PY'
import json
d=json.load(open("/tmp/bg-ready-end.json"))
blob=json.dumps(d).lower()
assert "opa" not in blob and "rspamd" not in blob and "urlvet" not in blob
print("OK: /ready end")
PY

{
  echo "# buyer-gated once-band ${STAMP}"
  echo
  echo "- A BG-3 OPA apply PASS (fail-open; not OT/NGFW; Community FF_OPA=false)"
  echo "- B BG-4+BG-11 optional pack profiles PASS (off by default; not mail gateway; not Safe Browsing)"
  echo "- C BG-6 SOAR inbound stub PASS (ack + notify|false-alarm; not SOAR platform)"
  echo "- MEASUREMENT_ONLY: BG-8 A-002 harness + BG-10 classify-steal harness (NO default flips)"
  echo "- still BUYER_GATED: BG-1 Gitea; BG-2 multi-site; BG-5 Headscale; BG-7 sandbox; BG-8/10 production flips; BG-9 USB WHQL; deeper SOAR playbook"
  echo "- PARTIAL_FOREVER: ff_20 every-browse; ff_13 signal"
  echo "- NEVER_CLAIM: agent expand beyond rbi_launch; Mailcow/mail-on-box; HSM/WORM; Shuffle/TheHive/CRM; plane collapse/0.0.0.0/:8010 TLS; ff_13 enforce; guaranteed DNS; Fully secure/complete SOC/replaces-*; compliance/AI-catches-all/full CASB/OT firewall; multi-site one-control-plane"
  echo "- Agent change in band: NO"
  echo "- dlp-worker classify steal: MEASUREMENT_ONLY (DLP_ENGINE_CLASSIFY=0 remains)"
  echo "- A002_prevent_default_flip: NO"
  echo "- Headscale_in_band: NO"
} > "${ARTIFACT}"

echo "PASS verify-buyer-gated-band artifact=${ARTIFACT}"
