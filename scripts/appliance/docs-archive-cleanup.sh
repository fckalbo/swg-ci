#!/usr/bin/env bash
# Reorganize project documentation: keep canonical docs, archive the rest.
# Safe to re-run (skips moves if source already gone).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

ARCH="$ROOT/docs/archive"
mkdir -p "$ARCH"/{audits,agent-handoffs,planning,deprecated-stacks,html-mirrors,root-duplicates,explanations-legacy,docsV2-superseded,delivery-artifacts,staging-playbooks}

mv_if() {
  local src="$1" dest="$2"
  [[ -e "$src" ]] || return 0
  mkdir -p "$(dirname "$dest")"
  if [[ -e "$dest" ]]; then
    rm -rf "$dest"
  fi
  mv "$src" "$dest"
  echo "archived: $src -> $dest"
}

echo "==> docs/archive layout at $ARCH"

# --- Root duplicates / obsolete ---
for f in PHASE-0-BASELINE.md PHASE-1-INFRA.md PHASE-2-WASM.md PHASE-3-SIDECAR.md PHASE-4-DLP-TAP.md \
  PHASE-5-PRODUCTION.md PHASE-6-EXTERNAL-REVIEW.md PHASE-6-TUNING.md PHASE-7-MIXED-UPLOAD.md PHASE-8-SCALING.md \
  AUDIT.md AUTH_AUDIT_REPORT.md AUTH_UI_AUDIT.md CURRENT_STATE_2.md HA_DEPLOY.md Agent.md CURRENT_ARCHITECTURE.md; do
  mv_if "$ROOT/$f" "$ARCH/root-duplicates/$f"
done

# --- Root stray copies (rsync / manual duplicates) ---
for f in APPLIANCE-VM-ARCH-BRIEF.md APPLIANCE-VM-TOPOLOGY.md COMPOSE-STACKS.md PHASE-9-SCALE-OUT.md; do
  mv_if "$ROOT/$f" "$ARCH/root-duplicates/$f"
done

# --- explanations (superseded by lab-classify + RUNBOOK) ---
if [[ -d "$ROOT/explanations" ]]; then
  mv_if "$ROOT/explanations" "$ARCH/explanations-legacy/explanations"
fi

# --- docs delivery / audit snapshots ---
mv_if "$ROOT/docs/html_audit_report" "$ARCH/delivery-artifacts/html_audit_report"
mv_if "$ROOT/docs/audit" "$ARCH/audits/docs-audit"
mv_if "$ROOT/docs/delivery_overview.html" "$ARCH/delivery-artifacts/delivery_overview.html"
mv_if "$ROOT/docs/delivery_test_report.html" "$ARCH/delivery-artifacts/delivery_test_report.html"
mv_if "$ROOT/docs/live_user_sysadmin_audit.md" "$ARCH/audits/live_user_sysadmin_audit.md"
mv_if "$ROOT/docs/performance_load_report.md" "$ARCH/audits/performance_load_report.md"
mv_if "$ROOT/docs/v2_test_compliance_report.md" "$ARCH/audits/v2_test_compliance_report.md"
mv_if "$ROOT/docs/ARCHITECTURE_DIAGRAM.md" "$ARCH/deprecated-stacks/ARCHITECTURE_DIAGRAM.md"
mv_if "$ROOT/docs/CURRENT_STATE_AND_FEATURES.md" "$ARCH/docsV2-superseded/CURRENT_STATE_AND_FEATURES-docs-copy.md"
mv_if "$ROOT/docs/v2_architecture_manifest.md" "$ARCH/deprecated-stacks/v2_architecture_manifest.md"
mv_if "$ROOT/docs/staging" "$ARCH/staging-playbooks/staging"

# --- docsV2 HTML mirrors ---
mv_if "$ROOT/docsV2/html" "$ARCH/html-mirrors/docsV2-html"
mv_if "$ROOT/docsV2/archive" "$ARCH/docsV2-superseded/docsV2-inner-archive"

# --- docsV2 superseded markdown (keep list is maintained in docsV2/README.md) ---
KEEP_DOCSV2=(
  README.md RUNBOOK.md IDENTITY.md LOAD_TESTING.md OBSERVABILITY.md
  SIEM_INTEGRATION.md SIEM_RESILIENCY_SPEC.md SECRETS.md CERT_ROTATION_DESIGN.md
  PILOT_CONNECTOR.md CHANNEL_AND_LICENSING.md customer-classification-paths-and-failopen.md
  grafana-dashboard-descriptions.md observability-by-role.md DATA_FLOW.md
)

shopt -s nullglob
for f in "$ROOT/docsV2"/*.md; do
  base="$(basename "$f")"
  skip=0
  for k in "${KEEP_DOCSV2[@]}"; do
    [[ "$base" == "$k" ]] && skip=1 && break
  done
  [[ "$skip" -eq 1 ]] && continue
  mv_if "$f" "$ARCH/docsV2-superseded/$base"
done

# --- misc root ---
mv_if "$ROOT/docsV2/data-flow.mermaid" "$ARCH/docsV2-superseded/data-flow.mermaid"
mv_if "$ROOT/docsV2/decision-map.mermaid" "$ARCH/docsV2-superseded/decision-map.mermaid"
mv_if "$ROOT/docsV2/architecture.mermaid" "$ARCH/docsV2-superseded/architecture.mermaid"
mv_if "$ROOT/docsV2/images" "$ARCH/docsV2-superseded/images"

echo "==> done. Canonical index: docs/README.md"

# --- Patch remaining stale references in kept RUNBOOK ---
if [[ -f "$ROOT/docsV2/RUNBOOK.md" ]]; then
  sed -i \
    -e 's/make stack-ha-data/.\/scripts\/deploy-lab-appliance-ha.sh/g' \
    -e 's/make stack-ha/.\/scripts\/deploy-lab-appliance-ha.sh/g' \
    -e 's/--profile ha --profile ha-sp/--profile appliance/g' \
    -e 's/--profile ha --profile ha-redundant/--profile appliance/g' \
    -e 's/--profile ha/--profile appliance/g' \
    -e 's/docker-compose\.ha-data\.yml/docker-compose.appliance-data.yml/g' \
    -e 's/docker-compose\.ha\.yml/docker-compose.yml/g' \
    "$ROOT/docsV2/RUNBOOK.md" || true
fi

if [[ -f "$ROOT/docsV2/IDENTITY.md" ]]; then
  sed -i \
    -e 's/docker-compose\.ha\.yml/docker-compose.yml/g' \
    -e 's/openldap:389/your-ad-dc:389/g' \
    "$ROOT/docsV2/IDENTITY.md" || true
fi
