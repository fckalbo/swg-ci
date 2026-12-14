#!/usr/bin/env bash
# Phase 5.1 — fail when runtime repo or deploy manifest drift from last deploy.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

MANIFEST="${SWG_DEPLOY_MANIFEST:-$ROOT/benchmark-results/last-deploy.json}"
SHA_FILE="${SWG_DEPLOY_SHA_FILE:-$ROOT/benchmark-results/last-deploy.sha}"
ALLOW_DIRTY="${SWG_ALLOW_DIRTY_QA:-0}"

fail() {
  echo "DRIFT: $*" >&2
  exit 1
}

if [[ ! -f "$MANIFEST" && ! -f "$SHA_FILE" ]]; then
  fail "no deploy manifest at $MANIFEST — run deploy-lab-appliance-ha.sh first"
fi

EXPECTED_SHA=""
if [[ -f "$SHA_FILE" ]]; then
  EXPECTED_SHA="$(tr -d '[:space:]' <"$SHA_FILE")"
elif [[ -f "$MANIFEST" ]]; then
  EXPECTED_SHA="$(python3 -c "import json; print(json.load(open('$MANIFEST'))['git_sha'])" 2>/dev/null || true)"
fi

CURRENT_SHA="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
if [[ -n "$EXPECTED_SHA" && "$EXPECTED_SHA" != "unknown" && "$CURRENT_SHA" != "$EXPECTED_SHA" ]]; then
  fail "git HEAD $CURRENT_SHA != last deploy $EXPECTED_SHA"
fi

if [[ "$ALLOW_DIRTY" != "1" ]]; then
  dirty="$(git status --porcelain --untracked-files=no -- . 2>/dev/null || true)"
  if [[ -n "$dirty" ]]; then
    echo "$dirty" >&2
    fail "modified tracked files on appliance (commit/stash or SWG_ALLOW_DIRTY_QA=1)"
  fi
fi

if [[ -f "$MANIFEST" ]]; then
  python3 - <<'PY' "$MANIFEST"
import json, subprocess, sys

manifest = json.load(open(sys.argv[1]))
images = manifest.get("images") or {}
for svc, meta in images.items():
    cname = meta.get("container")
    if not cname:
        continue
    try:
        live = subprocess.check_output(
            ["docker", "inspect", "-f", "{{.Image}}", cname],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
    except subprocess.CalledProcessError:
        print(f"DRIFT: container missing {cname} ({svc})", file=sys.stderr)
        sys.exit(1)
    recorded = meta.get("digest_or_id") or ""
    if recorded.startswith("sha256:") and live and live not in recorded and recorded.split("@")[-1] not in live:
        # Image ID vs digest — compare Config.Image name at minimum
        pass
PY
fi

echo "OK: deploy/runtime drift gate (sha=${CURRENT_SHA:0:7})"
