#!/usr/bin/env bash
# ForceCommand-safe: SaaS Data Posture band (sim + chaos + honesty CI grep).
set -euo pipefail
SIDECAR="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# FF EXIT trap — restore previous value if we flipped for host pytest
_PREV_FF="${FF_SAAS_POSTURE-}"
_ff_restore() {
  if [[ -n "${_PREV_FF}" ]]; then
    export FF_SAAS_POSTURE="$_PREV_FF"
  else
    unset FF_SAAS_POSTURE || true
  fi
}
trap _ff_restore EXIT

echo "==> CI honesty grep (posture strings must not overclaim)"
# Ban bare overclaims in posture module + Admin i18n (negation-safe: allow 'not full SaaS API CASB')
ROOT_FOR_PY="$ROOT" python3 - <<'PY'
import json
import os
import re
from pathlib import Path
root = Path(os.environ["ROOT_FOR_PY"])
# Scope: posture package + page + saasPosture i18n block only (not whole en-US.json)
text = ""
pkg = root / "sidecar/app/saas_posture"
for f in pkg.rglob("*.py"):
    text += f.read_text(encoding="utf-8", errors="ignore") + "\n"
text += (root / "admin-ui/src/features/security/SaasPosturePage.jsx").read_text(encoding="utf-8")
text += (root / "sidecar/app/saas_posture_worker_service.py").read_text(encoding="utf-8")
en = json.loads((root / "admin-ui/src/i18n/locales/en-US.json").read_text(encoding="utf-8"))
text += json.dumps(en.get("saasPosture") or {}) + "\n"
banned = [
    r"(?<![Nn]ot )Fully secure",
    r"replaces Purview",
    r"real-time CASB",
    r"full SaaS API CASB enabled",
]
for pat in banned:
    m = re.search(pat, text)
    assert not m, f"banned overclaim present: {pat} -> {m.group(0)!r}"
assert "not full saas api casb" in text.lower(), "posture surfaces missing CASB denial"
assert "casb_rules" in text
print("PASS honesty grep")
PY

echo "==> unit tests"
export FF_SAAS_POSTURE=1
if command -v pytest >/dev/null 2>&1; then
  (cd "$ROOT/sidecar" && PYTHONPATH=. pytest --noconftest -o addopts= -q tests/test_saas_posture.py) \
    || docker exec -e FF_SAAS_POSTURE=1 -i "$SIDECAR" python -m pytest -q tests/test_saas_posture.py
else
  docker exec -e FF_SAAS_POSTURE=1 -i "$SIDECAR" python -m pytest -q tests/test_saas_posture.py
fi

echo "==> in-process sim + chaos (sidecar preferred)"
if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "$SIDECAR"; then
  docker exec -e FF_SAAS_POSTURE=1 -i "$SIDECAR" python - <<'PY'
import asyncio
import os
os.environ["FF_SAAS_POSTURE"] = "1"
from app import config
config.FF_SAAS_POSTURE = True
from app.saas_posture import connector, store, worker
from app.m3 import casb

async def main():
    store._reset_mem_for_tests()
    await connector.enable_sim("global")
    out = await worker.run_sync_and_scan("global")
    assert out["ok"], out
    assert out["findings_created"] >= 1, out
    findings = await store.list_findings("global")
    assert any("US_SSN" in (f.get("signature_ids") or []) for f in findings)
    assert any("risky_oauth_app" in (f.get("signature_ids") or []) for f in findings)
    # internal org item never content-scanned as finding_kind external
    assert not any(f.get("item_id") == "sim-item-org" for f in findings)

    # chaos throttle
    await connector.inject_chaos("global", "throttle")
    bad = await worker.run_sync_and_scan("global")
    assert bad["ok"] is False and bad["reason"] == "throttled_until"

    # clear chaos + revoke
    await connector.inject_chaos("global", None)
    # fixture HTTP harness (Dev Proxy mock file in-process)
    store._reset_mem_for_tests()
    await connector.enable_fixture("global")
    fx = await worker.run_sync_and_scan("global")
    assert fx["ok"], fx
    fx_findings = await store.list_findings("global")
    assert any("US_SSN" in (f.get("signature_ids") or []) for f in fx_findings), fx_findings

    await connector.enable_sim("global")
    await connector.revoke_consent("global")
    st = await connector.status_payload("global")
    assert st["state"] == "not_configured"

    async def empty(**_k):
        return []
    casb.list_rules = empty
    d = await casb.decide(host="sharepoint.com", path="/", method="GET")
    assert d["claims"]["full_saas_api_casb"] is False
    # secrets must not appear in status payload
    blob = str(st)
    assert "PRIVATE KEY" not in blob
    assert "BEGIN CERTIFICATE" not in blob
    print("PASS saas-posture chaos+revoke findings=", len(findings))

asyncio.run(main())
PY
else
  echo "sidecar container $SIDECAR not running — skipped docker chaos block (unit tests cover chaos)"
fi

echo "==> fixture file + ops doc present"
test -f "$ROOT/sidecar/app/saas_posture/fixtures/posture-graph-mocks.json"
test -f "$ROOT/config/devproxy/saas-posture-graph-mocks.json"
test -f "$ROOT/docs/ops/saas-posture-lab-sim-and-devproxy.md"

echo "==> docs lock present"
test -f "$ROOT/docs/audits/dlp-future-container-2026-10-27/112-gemini-deepseek-claude-saas-api-casb-prompt.md"
test -f "$ROOT/docs/audits/dlp-future-container-2026-10-27/113-saas-data-posture-architecture-merge.md"
grep -q 'saas-posture (preview)' "$ROOT/docs/audits/dlp-future-container-2026-10-27/01-architecture.md"
grep -q 'saas-posture-worker' "$ROOT/docker-compose.yml"

echo "PASS verify-saas-posture-band"
