#!/usr/bin/env bash
# ForceCommand-safe: BG-4 + BG-11 optional Rspamd / url.vet pack profiles (off by default).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_MAIL_PACK FF_URLVET_PACK

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"

negation_safe_banned() {
  python3 - "$1" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
bans = [
    r"mail\s+gateway\s+shipped",
    r"on-box\s+mail\s+shipped",
    r"Mailcow",
    r"Safe\s+Browsing\s+shipped",
    r"every\s+risky\s+browse",
    r"replaces\s+mail\s+server",
]
neg = re.compile(r"\b(not|does\s+not|is\s+not|do\s+not|never|no|false|later|optional)\b", re.I)
for pat in bans:
    for m in re.finditer(pat, text, re.I):
        window = text[max(0, m.start() - 160) : m.end() + 160]
        if neg.search(window):
            continue
        if "claims" in window.lower() and "false" in window.lower():
            continue
        raise SystemExit(f"FAIL banned near {m.group(0)!r}: {window!r}")
print("OK: negation-safe banned scan")
PY
}

echo "==> compose pack profiles exist and stay off HA default path"
[[ -f docker-compose.pack-profiles.yml ]]
grep -q 'profiles: \["mail"\]' docker-compose.pack-profiles.yml
grep -q 'profiles: \["urlvet"\]' docker-compose.pack-profiles.yml
grep -qi 'Mailcow' docker-compose.pack-profiles.yml && {
  # Must be negation ("Never add Mailcow")
  grep -qi 'Never add Mailcow\|not.*Mailcow' docker-compose.pack-profiles.yml
}
# HA compose must NOT include pack profiles by default
if grep -E 'docker-compose.pack-profiles' scripts/appliance/sidecar-recreate.sh scripts/appliance/deploy-lab-appliance-ha.sh 2>/dev/null; then
  echo "FAIL: pack-profiles must not be on default HA path"
  exit 1
fi
grep -q 'FF_MAIL_PACK=\${FF_MAIL_PACK:-false}' docker-compose.lab-appliance.yml
grep -q 'FF_URLVET_PACK=\${FF_URLVET_PACK:-false}' docker-compose.lab-appliance.yml

echo "==> UI pack pages"
grep -q 'data-testid="mail-pack-page"' admin-ui/src/features/security/MailPackPage.jsx
grep -q 'data-testid="urlvet-pack-page"' admin-ui/src/features/security/UrlvetPackPage.jsx
grep -q 'security/mail-pack' admin-ui/src/App.jsx
grep -q 'security/urlvet-pack' admin-ui/src/App.jsx

echo "==> hot-patch"
./scripts/appliance/apply-buyer-gated-band.sh

echo "==> profile off → not_configured"
python3 ./scripts/ops/swg-admin.py show mail-pack | tee /tmp/bg-mail-off.json
python3 ./scripts/ops/swg-admin.py show urlvet-pack | tee /tmp/bg-urlvet-off.json
python3 - <<'PY'
import json
for path in ("/tmp/bg-mail-off.json","/tmp/bg-urlvet-off.json"):
  d=json.load(open(path))
  assert d.get("status")=="not_configured", d
  assert d.get("enabled") is False
  claims=d.get("claims") or {}
  if "mail" in path:
    assert claims.get("mail_gateway") is False
    assert claims.get("on_box_mail") is False
    assert claims.get("mailcow") is False
  else:
    assert claims.get("safe_browsing") is False
    assert claims.get("every_risky_browse") is False
print("OK: not_configured")
PY
negation_safe_banned /tmp/bg-mail-off.json
negation_safe_banned /tmp/bg-urlvet-off.json

echo "==> enable FF + accept → enabled honesty"
export FF_MAIL_PACK=true FF_URLVET_PACK=true
./scripts/appliance/sidecar-recreate.sh
./scripts/appliance/apply-buyer-gated-band.sh

python3 ./scripts/ops/swg-admin.py configure pack mail accept --confirm | tee /tmp/bg-mail-on.json
python3 ./scripts/ops/swg-admin.py configure pack urlvet accept --confirm | tee /tmp/bg-urlvet-on.json
python3 - <<'PY'
import json
for path, kind in (("/tmp/bg-mail-on.json","mail"),("/tmp/bg-urlvet-on.json","urlvet")):
  d=json.load(open(path))
  assert d.get("status")=="enabled", d
  assert d.get("enabled") is True
  detail=(d.get("detail") or d.get("banner") or "").lower()
  assert "not" in detail
  if kind=="mail":
    assert "mail gateway" in detail or "on-browse" in detail
    assert d.get("default_path")=="/api/v1/integrations/email/classify"
  else:
    assert "safe browsing" in detail or "risky browse" in detail or "on-browse" in detail
print("OK: enabled with honesty")
PY
negation_safe_banned /tmp/bg-mail-on.json
negation_safe_banned /tmp/bg-urlvet-on.json

echo "==> thin classify webhook still default path (module present)"
grep -q 'classify_path\|/api/v1/integrations/email/classify' sidecar/app/integrations/email_emitter.py

echo "==> clear packs + restore Community defaults"
python3 ./scripts/ops/swg-admin.py configure pack mail clear --confirm >/dev/null || true
python3 ./scripts/ops/swg-admin.py configure pack urlvet clear --confirm >/dev/null || true
unset FF_MAIL_PACK FF_URLVET_PACK || true
export FF_MAIL_PACK=false FF_URLVET_PACK=false
./scripts/appliance/sidecar-recreate.sh
./scripts/appliance/apply-buyer-gated-band.sh

echo "PASS verify-bg-pack-profiles"
