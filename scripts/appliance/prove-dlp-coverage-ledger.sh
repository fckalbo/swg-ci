#!/usr/bin/env bash
# ForceCommand-safe: 107 DLP coverage_ledger on GET /api/v1/admin/dlp/queue/status.
# Detect-path honesty only — skipped ≠ prevented; no BG-8 flip.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
OUT_DIR="${DLP_COVERAGE_OUT:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/dlp-coverage-ledger-${STAMP}"
REPORT="${OUT_DIR}/measurements-dlp-coverage-ledger-${STAMP}.md"
mkdir -p "$ARTIFACT"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"

JWT="$("$ROOT/scripts/appliance/mint-lab-admin-jwt.sh")"
[[ -n "$JWT" ]] || { echo "FAIL mint JWT"; exit 1; }
auth=(-H @"$(amastan_bearer_hdr "${JWT}")" -H "Content-Type: application/json")

echo "== 0 bump in-process counters via mime_honesty (sidecar exec) =="
# Prefer sidecar-a; fall back to first matching container.
SIDECAR_C="$(docker ps --format '{{.Names}}' | grep -E 'sidecar-a' | head -1 || true)"
[[ -n "$SIDECAR_C" ]] || SIDECAR_C="$(docker ps --format '{{.Names}}' | grep -E 'sidecar-' | head -1 || true)"
[[ -n "$SIDECAR_C" ]] || { echo "FAIL no sidecar container"; exit 1; }
# Gunicorn multi-worker: HTTP may hit a different process than docker exec.
# Prove mechanism in-process, then prove HTTP exposes the schema + honesty.
docker exec "$SIDECAR_C" python -c '
import json
from app.dlp.mime_honesty import coverage_ledger, note_mime_disposition, should_skip_body_scan
for ct in ("application/json", "image/png", "multipart/form-data; boundary=x", "application/zip"):
    _skip, disp, _reason = should_skip_body_scan(ct)
    note_mime_disposition(disp)
print(json.dumps(coverage_ledger()))
' | tee "$ARTIFACT/bump.json"

echo "== 1 GET /api/v1/admin/dlp/queue/status =="
curl -sf -m 15 "${SIDECAR}/api/v1/admin/dlp/queue/status" "${auth[@]}" \
  | tee "$ARTIFACT/queue-status.json"

export ARTIFACT REPORT STAMP
python3 - <<'PY'
import json, os
from pathlib import Path
art = Path(os.environ["ARTIFACT"])
report = Path(os.environ["REPORT"])
stamp = os.environ["STAMP"]
st = json.loads((art / "queue-status.json").read_text())
led = st.get("coverage_ledger") or {}
bump = {}
try:
    bump = json.loads((art / "bump.json").read_text().strip() or "{}")
except Exception:
    bump = {}
rows = []

def rec(cid, expect, got, detail):
    rows.append((cid, expect, got, detail, expect == got))

rec(
    "coverage_ledger_present",
    "true",
    "true" if isinstance(led, dict) and led else "false",
    "keys=" + ",".join(sorted(led.keys())) if isinstance(led, dict) else type(led).__name__,
)
rec(
    "has_scanned_key",
    "true",
    "true" if "scanned" in led else "false",
    str(led.get("scanned")),
)
rec(
    "has_skipped_key",
    "true",
    "true" if "skipped" in led else "false",
    str(led.get("skipped")),
)
rec(
    "honesty_mentions_not_prevented",
    "true",
    "true"
    if "prevent" in str(led.get("honesty") or "").lower()
    or "Skipped" in str(led.get("honesty") or "")
    else "false",
    str(led.get("honesty") or "")[:120],
)
total = int(led.get("total_seen") or 0)
rec(
    "total_seen_nonneg",
    "true",
    "true" if total >= 0 else "false",
    f"total_seen={total} scanned={led.get('scanned')} skipped={led.get('skipped')}",
)
# In-process bump must move (proves note_mime_disposition → coverage_ledger).
bump_total = int(bump.get("scanned") or 0) + int(bump.get("skipped") or 0)
rec(
    "in_process_ledger_moved",
    "true",
    "true" if bump_total >= 1 else "false",
    f"bump scanned+skipped={bump_total}",
)
# Never claim prevent on this path
rec(
    "no_prevented_field",
    "true",
    "true" if "prevented" not in led else "false",
    "coverage_ledger keys",
)

pass_n = sum(1 for r in rows if r[4])
fail_n = len(rows) - pass_n
lines = [
    f"# DLP coverage ledger proof {stamp}",
    "",
    f"**Pass:** {pass_n} · **Fail:** {fail_n}",
    "",
    "GET `/api/v1/admin/dlp/queue/status` → `coverage_ledger` (MIME scanned vs skipped).",
    "Detect-and-alert only — skipped ≠ prevented; BG-8 not flipped.",
    "",
    "## Cases",
    "| Case | Expect | Got | Detail |",
    "|------|--------|-----|--------|",
]
for r in rows:
    mark = "PASS" if r[4] else "FAIL"
    lines.append(f"| `{r[0]}` | {r[1]} | {r[2]} | {mark}: {r[3]} |")
lines += [
    "",
    "## Ledger snapshot",
    "```json",
    json.dumps(led, indent=2)[:2000],
    "```",
    "",
    "## Strong-for-appliance",
    "- [x] DLP coverage gaps shown on queue/status" if fail_n == 0 else "- [ ] DLP coverage gaps shown on queue/status",
    "",
    f"## Artifacts\n`{art}`",
    "",
]
report.write_text("\n".join(lines) + "\n")
print(report.read_text())
raise SystemExit(0 if fail_n == 0 else 1)
PY
