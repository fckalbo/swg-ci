#!/usr/bin/env bash
# One-shot: classify scripts into subfolders, delete ISE scripts, fix ROOT paths, update repo references.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
SCRIPTS="$ROOT/scripts"

declare -A MAP
add() { MAP["$1"]="$2"; }

# appliance
for f in deploy-lab-appliance-ha.sh lab-teardown-legacy-stacks.sh lab-appliance-ensure-proxy.sh \
  verify-appliance-health.sh repair-envoy-proxy.sh lab-test-stack.sh expand-lab-appliance-resources.sh \
  grow-appliance-root-filesystem.sh lab-appliance-disk-guard.sh upgrade-appliance.sh \
  migrate-repo-to-appliance.sh setup-appliance-dev-env.sh docs-archive-cleanup.sh resize-kvm-lab-vms.sh; do
  add "$f" appliance
done

# load-test
for f in lab-load-test-mixed.sh lab-load-test-timed.sh lab-load-test-users.sh lab-load-test-timing-report.py \
  lab-component-profiler.sh lab-classify-phase-gate.sh lab-prod-readiness-checklist.sh lab-soak-failover.sh \
  lab-upload-only-test.sh lab-sysctl-tune.sh lab-sync-envoy-classify-jwt.sh run_perf_storm.py \
  url_throughput_test.py ask-external-models-arch-review.sh; do
  add "$f" load-test
done

# runtime
for f in cert_rotation_daemon.py cert_rotation_lib.py cert_generator.py triton_entrypoint.sh \
  patch-envoy-wasm-plugin-config.sh patch-listeners-appeal-route.sh reload-envoy-listeners.sh \
  mongo-rs-entrypoint.sh mongo-rs-init-compose.sh generate-mongo-keyfile.sh render-alertmanager-config.sh \
  bootstrap-policy-lists.sh appliance-bootstrap-network.sh first-boot-netplan.sh install-first-boot-netplan.sh \
  sync-host-agent-env.sh install-host-agent.sh; do
  add "$f" runtime
done

# identity
for f in generate_jwt.py keycloak_configure_ai_swg.py set_admin_password.py set-admin-password-ha.sh \
  e2e_mint_admin_jwts.py e2e_mint_license_token.py; do
  add "$f" identity
done

# pilot
for f in pilot-connect.sh pilot-client.sh setup-pilot-client.sh install-pilot-ca.sh \
  package-swg-agent-windows.sh publish-swg-agent-to-lab-share.sh install-pilot-windows-clients.sh \
  install-swg-agent-windows.ps1 Apply-SWG-Lab-Proxy.ps1 Enroll-SWG-Agent.ps1 Enroll-SWG-Agent.bat \
  Install-SWG-Agent.ps1 Install-SWG-Agent.bat Fix-SWG-Lab-Now.bat SWG-Agent.cmd fix-winvm-proxy.sh \
  fix-winvm01-lab.ps1 fix-winvm02-firstboot.ps1 fix-winvm02-offline.sh winvm01_site_audit.py \
  seed-ad-lab.ps1 apply-proxy-gpo-lab.ps1 map-lab-share-logon.ps1 fix-client-dns-for-domain-join.ps1 \
  Fix-Firefox-Online-Install.ps1 check-proxy-status.sh; do
  add "$f" pilot
done

# ops
for f in health-check.sh verify-stack.sh verify-observability.sh clear-observability-logs.sh export-logs.sh \
  bypass-cursor-domains.sh setup-slack-alerts.sh fix-listeners-yaml-perms.sh fix-loki-volume-perms.sh \
  wasm-shadow-pilot-check.sh test-appeal-e2e.sh test-appeal-gateway.sh trace_validation.sh pilot-demo.sh \
  demo_pilot_traffic.sh demo-walkthrough.sh pilot-ops-bootstrap.sh p0-pilot-gate.sh swg-admin.py \
  migrate_mongo.py import_hosts_blocklist.py load_verification_policy_lists.py seed_categories.py \
  seed_milvus.py compose-teardown.sh teardown-stale-swg-project.sh stop-orphan-stacks.sh; do
  add "$f" ops
done

# host
for f in setup-kvm-lab-share.sh setup-lab-share-appliance.sh mount-lab-share-all.sh \
  install_docker_engine_ubuntu.sh check_docker_daemon.sh fix-nvidia-driver.sh; do
  add "$f" host
done

# gates
for f in production-hardening-gate.sh phase1-completion-gate.sh verify-p0-p1-engineering.sh \
  qa_post_remediation_fuzz.py onboarding-api-smoke.sh; do
  add "$f" gates
done

# ml
for f in download_deberta.py retrain_edge.py test_similarity.py; do
  add "$f" ml
done

# lib
add doc_render_common.py lib

# archive/eval-staging
for f in deploy-vmware-staging.sh validate-vmware-staging-compose.sh bootstrap-vmware-staging-env.sh \
  deploy-host-gpu-triton.sh provision-appliance-host.sh deploy-staging-vm-remote.sh deploy-sprint4-lab.sh \
  run-eval-compose-gate.sh run-local-eval-gate.sh e2e-phase2-gate.sh run-new-features-vm-gate.sh \
  run-vm-user-admin-smoke.sh vm-deploy-and-gate.sh validate-compose-profile.sh reexport-v1.0.1-eval.sh \
  sanitize-golden-appliance.sh restore-lab-from-golden.sh run-fresh-clone-lifecycle-gate.sh \
  migrate-vmware-clients-to-kvm.sh fix-lab-network.sh reinstall-virt-stack.sh push-pilot-rc1.sh \
  seed_ldap.sh; do
  add "$f" archive/eval-staging
done

# archive/delivery-audit
for f in render-docsv2-html.py render-explanations-html.py check-docsv2-html-drift.py render_delivery_html.py \
  sync-docs-portal-ledger.py start-docs.sh capture_audit_snapshots.py capture_audit_snapshots.mjs \
  capture_html_audit_snapshots.mjs capture_admin_sysadmin_verify.mjs generate_html_audit_report.py \
  run_html_audit_blueprint.py visual_crawl_capture.mjs visual_crawl_admin_only.mjs \
  visual_crawl_categories_only.mjs visual_crawl_policies_dlp_only.mjs run_visual_crawl.py \
  wait_login_and_capture.sh browser-proxy-media-validation.sh browser_proxy_media_validation.py \
  verify-traffic-pipeline.py verify_blocklist_blocks.py verify_blocklist_top1000.py fix_user_url_block.mjs \
  merge_envoy_policy_trace.py run_delivery_verification.sh run_persona_audit.py \
  run_v2_integration_harness.py run_blackbox_audit.py run_adversarial_audit.py run_sysadmin_diagnostic.py; do
  add "$f" archive/delivery-audit
done

# archive/sprint-gates
for f in run-email-ingest-gate.sh run-mixed-channel-gate.sh run-redis-stress-gate.sh run-upgrade-smoke.sh \
  run-pilot-status-gate.sh run-license-block-page-gate.sh run-appliance-network-lifecycle-gate.sh \
  run-appliance-network-rollback-gate.sh; do
  add "$f" archive/sprint-gates
done

# archive/legacy-ha
for f in ha-redundant-up.sh reset-ha-data-volumes.sh; do
  add "$f" archive/legacy-ha
done

echo "==> remove ISE scripts"
rm -f "$SCRIPTS/ise_purge_inactive_endpoints.py" "$SCRIPTS/ise_recovery.py"

echo "==> create layout"
mkdir -p "$SCRIPTS"/{appliance,load-test,runtime,identity,pilot,ops,host,gates,ml,lib,archive/{eval-staging,delivery-audit,sprint-gates,legacy-ha},data}

echo "==> move scripts"
shopt -s nullglob
for f in "$SCRIPTS"/*.{sh,py,ps1,bat,cmd,mjs}; do
  base="$(basename "$f")"
  [[ "$base" == "reorganize-scripts.sh" ]] && continue
  dest_dir="${MAP[$base]:-}"
  if [[ -z "$dest_dir" ]]; then
    echo "WARN: unmapped $base (left in scripts/)" >&2
    continue
  fi
  mkdir -p "$SCRIPTS/$dest_dir"
  if [[ -e "$SCRIPTS/$dest_dir/$base" ]]; then
    rm -f "$SCRIPTS/$dest_dir/$base"
  fi
  mv "$f" "$SCRIPTS/$dest_dir/$base"
done

echo "==> fix ROOT in shell scripts (scripts/<cat>/file -> repo root)"
while IFS= read -r -d '' f; do
  sed -i \
    -e 's|dirname "${BASH_SOURCE\[0\]}")/.." |dirname "${BASH_SOURCE[0]}")/../..|g' \
    -e 's|dirname "$0")/.." |dirname "$0")/../..|g' \
    "$f" 2>/dev/null || true
done < <(find "$SCRIPTS" -name '*.sh' -print0)

echo "==> update references in repo"
export ROOT
python3 <<'PY'
import os, re
root = os.environ["ROOT"]
scripts = os.path.join(root, "scripts")
mapping = {}
for dirpath, _, files in os.walk(scripts):
    for name in files:
        if name in ("reorganize-scripts.sh",):
            continue
        rel = os.path.relpath(os.path.join(dirpath, name), scripts)
        if "/" in rel:
            mapping[name] = f"scripts/{rel}"

skip_dirs = {".git", "node_modules", ".venv-test", "sidecar-cache", "__pycache__", "dist", "bin"}
exts = {".md", ".yml", ".yaml", ".sh", ".py", ".ps1", ".bat", ".cmd", ".mjs", ".js", ".jsx", ".env.example"}

items = sorted(mapping.items(), key=lambda x: -len(x[0]))

def patch_file(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except (OSError, UnicodeError):
        return False
    orig = text
    for base, new in items:
        text = text.replace(f"scripts/{base}", new)
    text = text.replace("/scripts/cert_rotation_daemon.py", "/scripts/runtime/cert_rotation_daemon.py")
    text = text.replace("/app/scripts/patch-envoy-wasm-plugin-config.sh", "/app/scripts/runtime/patch-envoy-wasm-plugin-config.sh")
    text = text.replace("/scripts/mongo-rs-entrypoint.sh", "/scripts/runtime/mongo-rs-entrypoint.sh")
    text = text.replace("/scripts/mongo-rs-init-compose.sh", "/scripts/runtime/mongo-rs-init-compose.sh")
    text = text.replace("/scripts/triton_entrypoint.sh", "/scripts/runtime/triton_entrypoint.sh")
    text = text.replace("/scripts/keycloak_configure_ai_swg.py", "/scripts/identity/keycloak_configure_ai_swg.py")
    text = text.replace("chmod +x scripts/*.sh", "find scripts -name '*.sh' -exec chmod +x {} +")
    text = text.replace("chmod +x bin/pilot-connect scripts/*.sh", "chmod +x bin/pilot-connect; find scripts -name '*.sh' -exec chmod +x {} +")
    if text != orig:
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return True
    return False

changed = 0
for dirpath, dirnames, filenames in os.walk(root):
    dirnames[:] = [d for d in dirnames if d not in skip_dirs]
    for name in filenames:
        if name == "reorganize-scripts.sh":
            continue
        path = os.path.join(dirpath, name)
        if name == "Makefile" or name.startswith("Dockerfile") or os.path.splitext(name)[1] in exts:
            if patch_file(path):
                changed += 1

print(f"patched {changed} files")
PY

echo "==> chmod +x shell scripts"
find "$SCRIPTS" -name '*.sh' -exec chmod +x {} +

echo "==> done — see scripts/README.md"
