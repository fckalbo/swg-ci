#!/usr/bin/env bash
# Assemble an offline Amastan update bundle from export-images output + SBOM + cosign.
#
# Signing uses sign-release-blob.sh (offline host only). CI must never hold the
# release key. The appliance verifies against the pinned on-box public key
# (/etc/amastan/release/cosign.pub); RELEASE.pub in the bundle is informational.
set -euo pipefail

die() { printf 'build-update-bundle: %s\n' "$*" >&2; exit 1; }
log() { printf 'build-update-bundle: %s\n' "$*" >&2; }

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
EXPORT_DIR=""
OUT_DIR=""
EDITION=""
RELEASE_VERSION=""
KEY=""
GIT_REF=""
BASE_REF=""
MAKE_TAR=0

# W9 UPDATE-COMPOSE (docs/design/w9-1-siem-tls.md §14.16-§14.18): the files under /opt/amastan an
# update ships. Each is copied to config/<path>, signed as a member and listed in config_paths, so
# the install writes it and the rollback point keeps its previous bytes.
# W9 item 7 (RULING (CTO) Q-ITEM7): the list is derived, never edited by hand. Its one source of
# truth is scripts/release/update_config_paths.py: what the box reads from its install root (the
# compose files and their bind mounts, the stack start and its helpers, the host units the refresh
# and the image install, the files the Go programs run), product-owned (box-local files never) and
# touched since the base release. `update_config_paths.py --write` writes the block below;
# `--table` says, per path, which reader needs it. The guard stops a build whose list is not the
# derivation. One path per word, no comment inside the list.
UPDATE_CONFIG_PATHS=(
  .env.example
  appliance-cli/internal/diskencrypt/amastan-test-env-vars.list
  compose/admin-ui-https.yml
  compose/archive/docker-compose.ha-data.yml
  compose/community/appliance-ai-guard.yml
  compose/community/appliance-ha-deps.yml
  compose/community/appliance-mail.yml
  compose/community/appliance-scan.yml
  compose/community/appliance-services.yml
  compose/layout/lite.yml
  compose/layout/standard.yml
  compose/modules/activity-sensor-env.yml
  compose/modules/alertmanager-pagerduty.yml
  compose/modules/goblin.yml
  compose/modules/keycloak-broker.yml
  compose/modules/own-monitoring-env.yml
  compose/modules/sidecar-core-deps-standard.yml
  compose/modules/sidecar-core-deps.yml
  compose/modules/sidecar-runtime-env.yml
  compose/overlays/mgmt-egress-alertmanager.yml
  compose/overlays/mgmt-egress.yml
  compose/packs/community-pack.yml
  compose/packs/lite-ml-pin.yml
  compose/packs/lite-pack.yml
  config/envoy-a.yaml.tmpl
  config/envoy-b.yaml.tmpl
  config/envoy-sds-leaf.yaml
  config/envoy-standard.yaml.tmpl
  config/envoy.yaml.tmpl
  config/envoy/lua/pr15_response_scan.lua
  config/goblin/IMAGE
  config/haproxy.cfg
  config/haproxy/haproxy-standard.cfg
  config/packs/gateway-reserve.json
  config/promtail/promtail-config.yaml
  config/sku/community-lite.env
  config/sku/community.env
  docker-compose.appliance-data.yml
  docker-compose.yml
  monitoring/alertmanager/alertmanager.pagerduty.yml.tpl
  monitoring/alertmanager/alertmanager.slack.yml.tpl
  monitoring/alertmanager/alertmanager.webhook.yml.tpl
  monitoring/alertmanager/alertmanager.yml
  monitoring/prometheus/alert-rules-w3k-ca.yml
  monitoring/prometheus/alert-rules-w3p-redis.yml
  monitoring/prometheus/alert-rules-w6f-outage.yml
  monitoring/prometheus/alert-rules-w6r-cert.yml
  monitoring/prometheus/alert-rules-w7-activity.yml
  monitoring/prometheus/alert-rules.yml
  monitoring/prometheus/prometheus-ha.yml
  monitoring/prometheus/prometheus-standard.yml
  monitoring/prometheus/prometheus.yml
  packaging/host/firewall/amastan-egress-state-write
  packaging/host/firewall/amastan-host-firewall.sh
  packaging/host/firewall/amastan-wait-online
  packaging/image/amastan-source-paths.txt
  packaging/image/files/amastan-agent.service
  packaging/image/files/amastan-ca-activated
  packaging/image/files/amastan-ca-activated.path
  packaging/image/files/amastan-ca-activated.service
  packaging/image/files/amastan-data-disk-boot
  packaging/image/files/amastan-data-disk-boot.service
  packaging/image/files/amastan-data-disk-enrol
  packaging/image/files/amastan-grow-later
  packaging/image/files/amastan-grow-root
  packaging/image/files/amastan-host-firewall.service
  packaging/image/files/amastan-selftest.service
  packaging/image/files/amastan-stack-up
  packaging/image/files/amastan-stack.service
  packaging/image/files/amastan-stack.service.d-data-disk-mount.conf
  packaging/image/files/amastan-token-renew
  packaging/image/files/amastan-token-renew.service
  packaging/image/files/docker.service.d-data-disk-mount.conf
  packaging/image/files/sshd_config.d-amastan-hardening.conf
  packaging/image/files/sysctl.d-99-amastan-hardening.conf
  packaging/image/scripts/lib-provision.sh
  scripts/appliance/lib-modules.sh
  scripts/appliance/lib-runtime-env.sh
  scripts/appliance/lib-sso-enabled.sh
  scripts/appliance/resolve_modules.py
  scripts/appliance/stack-prepare/appeal-base.py
  scripts/appliance/stack-prepare/lib-stack-prepare.sh
  scripts/appliance/stack-prepare/redis-with-maxmemory.sh
  scripts/appliance/stack-prepare/safe-owner.py
  scripts/appliance/stack-prepare/sidecar-helper.py
  scripts/appliance/stack-prepare/tls-bootstrap.py
  scripts/goblin/pack_memory_budget.py
  scripts/goblin/render-appliance-env.sh
  scripts/identity/keycloak_configure_ai_swg.py
  scripts/integrations/check_mgmt_egress_subnet.py
  scripts/productization/amastan-test-env.sh
  scripts/productization/disk-encryption/first-boot-enrol.sh
  scripts/productization/install-host-branding.sh
  scripts/release/lib-community-compose.sh
  scripts/release/lib-verify-preloaded-images.sh
  scripts/render-alertmanager-config.sh
  scripts/runtime/cert_rotation_daemon.py
  scripts/runtime/certmgmt/admin_ui.py
  scripts/runtime/certmgmt/ca_lifecycle.py
  scripts/runtime/certmgmt/ca_store.py
  scripts/runtime/certmgmt/crypto.py
  scripts/runtime/certmgmt/envoy_public.py
  scripts/runtime/certmgmt/http_api.py
  scripts/runtime/certmgmt/leaf_rotator.py
  scripts/runtime/envoy-entrypoint.sh
  scripts/runtime/mongo-rs-init-compose.sh
  scripts/runtime/redis-with-requirepass.sh
  scripts/runtime/render-envoy-configs.py
  sidecar/app/identity/broker_host.py
  sidecar/app/proxy_dest_guard.py
  sidecar/app/templates/upstream_unreachable_reply.yaml
  third_party/goblin/deploy/appliance/caddy/Caddyfile
  third_party/goblin/deploy/appliance/goblin.compose.yml
  third_party/goblin/deploy/appliance/seccomp/neko-session.json
  third_party/goblin/scripts/g0-session-firewall.sh
)
# Lite is frozen (CTO lock, W9 item 7 brief): this is the list every edition shipped before item 7.
# Round 2, Q-LITE (fail closed): no Lite bundle is built while this list misses a file a Lite box
# reads that changed since the base (lite_frozen_incomplete, each file named;
# `update_config_paths.py --lite-missing`). The guard refuses a box-local path in it too.
UPDATE_CONFIG_PATHS_LITE=(
  docker-compose.yml
  docker-compose.appliance-data.yml
  compose/admin-ui-https.yml
  compose/archive/docker-compose.ha-data.yml
  compose/community/appliance-ai-guard.yml
  compose/community/appliance-ha-deps.yml
  compose/community/appliance-mail.yml
  compose/community/appliance-scan.yml
  compose/community/appliance-services.yml
  compose/layout/lite.yml
  compose/layout/standard.yml
  compose/modules/alertmanager-pagerduty.yml
  compose/modules/goblin.yml
  compose/modules/keycloak-broker.yml
  compose/modules/own-monitoring-env.yml
  compose/modules/sidecar-core-deps-standard.yml
  compose/modules/sidecar-core-deps.yml
  compose/modules/sidecar-runtime-env.yml
  compose/overlays/mgmt-egress.yml
  compose/packs/community-pack.yml
  compose/packs/lite-ml-pin.yml
  compose/packs/lite-pack.yml
  monitoring/alertmanager/alertmanager.pagerduty.yml.tpl
  scripts/appliance/lib-modules.sh
  scripts/appliance/lib-runtime-env.sh
  scripts/appliance/lib-sso-enabled.sh
  scripts/appliance/resolve_modules.py
  scripts/appliance/stack-prepare/appeal-base.py
  scripts/appliance/stack-prepare/lib-stack-prepare.sh
  scripts/appliance/stack-prepare/redis-with-maxmemory.sh
  scripts/appliance/stack-prepare/safe-owner.py
  scripts/appliance/stack-prepare/sidecar-helper.py
  scripts/appliance/stack-prepare/tls-bootstrap.py
  scripts/integrations/check_mgmt_egress_subnet.py
  scripts/render-alertmanager-config.sh
  scripts/release/lib-community-compose.sh
  scripts/release/lib-verify-preloaded-images.sh
  packaging/host/firewall/amastan-host-firewall.sh
  packaging/host/firewall/amastan-egress-state-write
  packaging/host/firewall/amastan-wait-online
  packaging/host/firewall/amastan-host-firewall-check.service
  packaging/host/firewall/amastan-host-firewall-check.timer
  packaging/host/firewall/docker.service.d-amastan-host-firewall.conf
  packaging/host/firewall/amastan-stack.service.d-amastan-host-firewall.conf
  packaging/image/files/amastan-stack-up
  packaging/image/files/amastan-stack.service
  packaging/image/files/amastan-host-firewall.service
  packaging/image/files/amastan-agent.service
  packaging/image/files/amastan-ca-activated.service
  packaging/image/files/amastan-data-disk-boot.service
  packaging/image/files/amastan-token-renew.service
  packaging/image/files/amastan-selftest.service
  packaging/image/files/amastan-token-renew
  packaging/image/files/amastan-ca-activated
  packaging/image/files/amastan-data-disk-boot
  packaging/image/files/amastan-data-disk-enrol
  packaging/image/files/amastan-grow-later
  packaging/image/files/amastan-grow-root
  scripts/productization/amastan-test-env.sh
)

usage() {
  cat <<'EOF'
Usage: build-update-bundle.sh --export-dir DIR --out DIR --edition lite|community \
  --release-version VER [--git-ref REF] [--base-ref REF] [--key PATH] [--tar]

Assembles amastan-update-<edition>-<version>.d/ with manifest.json (+ .sig),
images/, sbom/, wasm/, migrations/, config/, optional agent/, and informational RELEASE.pub.

--base-ref names the oldest release this update applies on (default: the one line of
scripts/release/update-base-ref). The build stops when a watched file the image ships changed
since that release and is not in UPDATE_CONFIG_PATHS, and when UPDATE_CONFIG_PATHS is not the
derivation of scripts/release/update_config_paths.py (a box-local path, a derived one missing, or,
against the pinned base, one more), when a host file the image installs is neither refreshed by
the update nor named not needed, and when the mode a fresh image gives a listed path cannot be
placed (the manifest's config_modes carries each one). --edition lite ships the frozen
UPDATE_CONFIG_PATHS_LITE, and is refused (lite_frozen_incomplete) while that list misses a file a
Lite box reads that changed since the base.

--tar also writes amastan-update-<edition>-<version>.tar: the same directory as one
POSIX pax tar (members relative to the bundle root, plain files and directories
only), the file System > Updates in the Admin UI accepts. The appliance checks
the signature inside it; the tar itself is only the container.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --export-dir) shift; EXPORT_DIR=${1:?}; shift ;;
    --out) shift; OUT_DIR=${1:?}; shift ;;
    --edition) shift; EDITION=${1:?}; shift ;;
    --release-version) shift; RELEASE_VERSION=${1:?}; shift ;;
    --git-ref) shift; GIT_REF=${1:?}; shift ;;
    --base-ref) shift; BASE_REF=${1:?}; shift ;;
    --key) shift; KEY=${1:?}; shift ;;
    --tar) MAKE_TAR=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

[[ -n $EXPORT_DIR && -n $OUT_DIR && -n $EDITION && -n $RELEASE_VERSION ]] \
  || die "--export-dir, --out, --edition and --release-version are required"
[[ $EDITION == lite || $EDITION == community ]] || die "edition must be lite or community"
# The Lite edition ships the frozen Lite list (see UPDATE_CONFIG_PATHS_LITE above).
UPDATE_CONFIG_PATHS_EDITION=community
if [[ $EDITION == lite ]]; then
  UPDATE_CONFIG_PATHS=("${UPDATE_CONFIG_PATHS_LITE[@]}")
  UPDATE_CONFIG_PATHS_EDITION=lite
fi
[[ -d $EXPORT_DIR ]] || die "export dir not found: $EXPORT_DIR"

# W9 UPDATE-COMPOSE condition 3: nothing forgotten. Runs before anything is copied.
# Watched: what starts the stack (compose files, the prepare library and its helpers, the compose
# builders), the host units the update refreshes, and (W9 bundle fix; Community, Lite ships its
# frozen list) everything under config/ and scripts/runtime/: there a changed file the update does
# not ship is named in NOT_ON_BOX (update_config_paths.py, with its reader evidence) or stops the
# build. A box-local one there is never bundled and is reported (update_box_local_changed).
# A case pattern's * also matches "/".
update_config_path_watched() {
  case $1 in
    docker-compose*.yml | compose/* | scripts/appliance/stack-prepare/* | scripts/appliance/lib-*.sh \
      | scripts/appliance/resolve_modules.py | scripts/release/lib-community-compose.sh \
      | scripts/release/lib-verify-preloaded-images.sh | packaging/image/files/amastan-stack-up \
      | packaging/host/firewall/* | packaging/image/files/amastan-*.service \
      | packaging/image/files/amastan-token-renew | packaging/image/files/amastan-ca-activated \
      | packaging/image/files/amastan-data-disk-boot | packaging/image/files/amastan-data-disk-enrol \
      | packaging/image/files/amastan-grow-later | packaging/image/files/amastan-grow-root \
      | scripts/productization/amastan-test-env.sh | config/* | scripts/runtime/*)
      return 0 ;;
  esac
  return 1
}
update_config_paths_guard() {
  local base commit allow_base allow f st rel entry shipped listed problems=0
  local derive=$REPO_ROOT/scripts/release/update_config_paths.py
  local -a allow_paths=() unlisted=() unshipped=()
  base=$BASE_REF
  if [[ -z $base && -f $REPO_ROOT/scripts/release/update-base-ref ]]; then
    base="$(sed -n '1{s/[[:space:]]//g;p;}' "$REPO_ROOT/scripts/release/update-base-ref")"
  fi
  [[ -n $base ]] || die "base_ref_required: no --base-ref and no scripts/release/update-base-ref"
  commit="$(git -C "$REPO_ROOT" rev-parse --verify --quiet "${base}^{commit}")" \
    || die "base_ref_required: git cannot resolve the base release $base"
  # The image ships the paths of the base's allowlist and of this tree's (both through the
  # archive library's reader).
  allow_base="$(mktemp)"
  git -C "$REPO_ROOT" show "${commit}:packaging/image/amastan-source-paths.txt" >"$allow_base" \
    || { rm -f "$allow_base"; die "base_ref_required: the base release has no packaging/image/amastan-source-paths.txt"; }
  allow="$(
    set -euo pipefail
    # shellcheck source=../productization/image/lib-amastan-source-archive.sh
    source "$REPO_ROOT/scripts/productization/image/lib-amastan-source-archive.sh"
    AMASTAN_SOURCE_PATHS_FILE="$allow_base" amastan_source_archive_paths
    AMASTAN_SOURCE_PATHS_FILE="$REPO_ROOT/packaging/image/amastan-source-paths.txt" amastan_source_archive_paths
  )" || { rm -f "$allow_base"; die "update_config_paths: cannot read the image allowlists"; }
  rm -f "$allow_base"
  mapfile -t allow_paths <<<"$allow"
  for rel in "${UPDATE_CONFIG_PATHS[@]}"; do
    [[ $rel != /* && $rel != ../* && $rel != */../* && $rel != */ ]] || die "update_config_path_bad:$rel"
    [[ -f $REPO_ROOT/$rel && ! -L $REPO_ROOT/$rel ]] || die "update_config_path_absent:$rel"
  done
  # The files copied are this tree's, so the base is compared with the working tree (tracked
  # changes, plus untracked files as added). --git-ref stays the label written into the manifest.
  local changes
  changes="$(
    set -euo pipefail
    git -C "$REPO_ROOT" diff --no-renames --name-status "$commit" --
    git -C "$REPO_ROOT" ls-files --others --exclude-standard | sed 's/^/A\t/'
  )" || die "update_config_paths: git diff against $commit failed"
  while IFS=$'\t' read -r st f; do
    [[ -n ${f:-} ]] || continue
    update_config_path_watched "$f" || continue
    shipped=0
    for entry in "${allow_paths[@]}"; do
      [[ -n $entry ]] || continue
      if [[ $f == "${entry%/}" || ($entry == */ && $f == "$entry"*) ]]; then shipped=1; break; fi
    done
    ((shipped)) || continue
    if [[ $st == D ]]; then
      log "update_config_path_deleted:$f (an install cannot delete a file)"
      problems=1
      continue
    fi
    listed=0
    for rel in "${UPDATE_CONFIG_PATHS[@]}"; do
      [[ $rel == "$f" ]] && { listed=1; break; }
    done
    ((listed)) && continue
    case $f in
      # Lite ships its frozen list (as before the W9 bundle fix): what a Lite box reads here is
      # the Q-LITE check's below (lite_frozen_incomplete).
      config/* | scripts/runtime/*) [[ $UPDATE_CONFIG_PATHS_EDITION == lite ]] || unlisted+=("$f") ;;
      *) unshipped+=("$f") ;;
    esac
  done <<<"$changes"
  # W9 bundle fix: under config/ and scripts/runtime/, an unlisted file named in NOT_ON_BOX is not
  # read on the box (its entry says why), a box-local one is never bundled, and a host file named in
  # REFRESH_NOT_NEEDED or FRESH_IMAGES_ONLY is decided by the units check below. Without the
  # derivation every unlisted file is missing (and the build stops below for it anyway).
  if ((${#unlisted[@]})); then
    if [[ -f $derive ]]; then
      local accounted
      accounted="$(python3 "$derive" --root "$REPO_ROOT" --unaccounted "${unlisted[@]}")" \
        || die "update_config_paths: cannot read NOT_ON_BOX from $derive"
      [[ -z $accounted ]] || mapfile -t -O "${#unshipped[@]}" unshipped <<<"$accounted"
    else
      unshipped+=("${unlisted[@]}")
    fi
  fi
  for f in "${unshipped[@]}"; do
    log "update_config_path_missing:$f (changed since $base; add it to UPDATE_CONFIG_PATHS, or to NOT_ON_BOX in update_config_paths.py with its reader evidence)"
    problems=1
  done
  ((problems == 0)) || die "update_config_paths: the update would leave the box on a stale compose set (see above)"
  # W9 item 7: the list is the derivation (update_config_paths.py). Every edition: no box-local
  # path (update_config_path_box_local), and no stale NOT_ON_BOX entry
  # (update_config_path_not_on_box_stale). Community: every file the box reads and the release line
  # touched since this base is listed (update_config_path_underived); against the pinned base
  # (scripts/release/update-base-ref) nothing else is (update_config_path_overlisted). Lite: its
  # list is frozen, so only box-local paths are refused here (the Q-LITE check follows).
  local pinned="" mode
  [[ -f $derive ]] || die "update_config_paths: missing $derive (the derivation of UPDATE_CONFIG_PATHS)"
  if [[ -f $REPO_ROOT/scripts/release/update-base-ref ]]; then
    pinned="$(sed -n '1{s/[[:space:]]//g;p;}' "$REPO_ROOT/scripts/release/update-base-ref")"
    pinned="$(git -C "$REPO_ROOT" rev-parse --verify --quiet "${pinned}^{commit}" 2>/dev/null || true)"
  fi
  if [[ $UPDATE_CONFIG_PATHS_EDITION == lite ]]; then
    mode=--box-local-only
  elif [[ $commit == "$pinned" ]]; then
    mode=--exact
  else
    mode=--superset
  fi
  local listed_ok=1
  python3 "$derive" --root "$REPO_ROOT" --base-ref "$commit" --check-paths "${UPDATE_CONFIG_PATHS[@]}" "$mode" || listed_ok=0
  # W9 item 7 round 2, Q-LITE (fail closed): the frozen Lite list ships only while it misses no file
  # a Lite box reads that changed since the pinned base (or this --base-ref). A checkout without the
  # pinned base cannot check that, and is refused the same way.
  if [[ $UPDATE_CONFIG_PATHS_EDITION == lite ]]; then
    local missing="" rc=0
    if [[ -z $pinned ]]; then
      die "lite_frozen_incomplete: the pinned base ($(sed -n 1p "$REPO_ROOT/scripts/release/update-base-ref" 2>/dev/null)) is not in this checkout, so the frozen Lite list cannot be checked; no Lite bundle"
    fi
    missing="$(python3 "$derive" --root "$REPO_ROOT" --base-ref "$commit" --lite-missing)" || rc=$?
    if ((rc != 0)); then
      [[ -n $missing ]] || die "lite_frozen_incomplete: the Lite check failed (see above); no Lite bundle"
      die "lite_frozen_incomplete: the frozen Lite list (UPDATE_CONFIG_PATHS_LITE) misses files a Lite box reads that changed since the base; no Lite bundle: ${missing//$'\n'/ }"
    fi
  fi
  ((listed_ok)) || die "update_config_paths: UPDATE_CONFIG_PATHS is not the derivation (see above; update_config_paths.py --write)"
  # Q-UNITS: every host file the image installs from the install root is refreshed by the update, or
  # named not needed; a not-needed one touched since this base stops here (decide it).
  python3 "$derive" --root "$REPO_ROOT" --base-ref "$commit" --units-check \
    || die "update_host_units: a host file the image installs is neither refreshed nor named not needed (see above)"
  # Q-MODE: the mode a fresh image gives each path and each directory above it (the signed
  # manifest's config_modes); a path whose image mode cannot be placed stops the build.
  python3 "$derive" --root "$REPO_ROOT" --modes "${UPDATE_CONFIG_PATHS[@]}" "$WASM_LIVE" >"$MODES_JSON" \
    || die "update_config_paths: an image mode cannot be placed (see above)"
}
WASM_LIVE=config/my_wasm_filter.wasm
MODES_JSON=$(mktemp)
trap 'rm -f "$MODES_JSON"' EXIT
update_config_paths_guard

EMIT="$REPO_ROOT/scripts/release/emit-release-sbom.py"
SIGN="$REPO_ROOT/scripts/release/sign-release-blob.sh"
[[ -f $EMIT ]] || die "missing $EMIT"
[[ -x $SIGN ]] || die "missing executable $SIGN"

BUNDLE="$OUT_DIR/amastan-update-${EDITION}-${RELEASE_VERSION}.d"
rm -rf "$BUNDLE"
mkdir -p "$BUNDLE"/{images,sbom,wasm,migrations,config,agent}

# Copied before the members are hashed below, so each config/<path> is signed.
for rel in "${UPDATE_CONFIG_PATHS[@]}"; do
  mkdir -p "$(dirname "$BUNDLE/config/$rel")"
  cp -p "$REPO_ROOT/$rel" "$BUNDLE/config/$rel" || die "copy failed: $rel"
done

EXPORT_MANIFEST="$EXPORT_DIR/manifest.json"
SBOM_INPUT=$(mktemp)
LISTED_FILE=$(mktemp)
trap 'rm -f "$SBOM_INPUT" "$SBOM_INPUT.images" "$LISTED_FILE" "$MODES_JSON"' EXIT

# Copy image tarballs from export-images layout (bundle_format 2).
if [[ -d $EXPORT_DIR/images ]]; then
  IMAGE_SRC=$EXPORT_DIR/images
else
  IMAGE_SRC=$EXPORT_DIR
fi
if [[ -f $EXPORT_MANIFEST ]]; then
  # The export manifest decides which images ship: only the files it lists are copied (and so hashed
  # and signed into members). Anything else in the export directory stays out of the bundle.
  python3 - "$EXPORT_MANIFEST" "$LISTED_FILE" <<'PY' || die "export manifest refused: $EXPORT_MANIFEST"
import json, os, sys
manifest, out = sys.argv[1:3]
try:
    export = json.load(open(manifest, encoding="utf-8"))
except (OSError, ValueError) as e:
    raise SystemExit(f"build-update-bundle: export manifest unreadable: {e}")
rows = export.get("images") if isinstance(export, dict) else None
if not isinstance(rows, list) or not rows:
    raise SystemExit("build-update-bundle: export manifest lists no images")
names = []
owner = {}  # bundle basename -> image ref of the first row naming it
for img in rows:
    if not isinstance(img, dict):
        raise SystemExit(f"build-update-bundle: export manifest row is not an object: {img!r}")
    blob = str(img.get("bundle") or "").strip()
    base = os.path.basename(blob)
    if not base or base in (".", "..") or "\n" in base or "\0" in base:
        raise SystemExit(f"build-update-bundle: export manifest row has a bad bundle name: {img!r}")
    ref = str(img.get("image") or img.get("name") or "").strip()
    if base in owner and owner[base] != ref:
        # One tarball claimed by two image names: do not guess which one it carries.
        raise SystemExit(
            f"build-update-bundle: export manifest names {base} for two images: {owner[base]!r} and {ref!r}"
        )
    owner.setdefault(base, ref)
    if base not in names:
        names.append(base)
with open(out, "w", encoding="utf-8") as f:
    f.write("".join(n + "\0" for n in names))
PY
  mapfile -d '' LISTED <"$LISTED_FILE"
  ((${#LISTED[@]} > 0)) || die "export manifest lists no images"
  for blob in "${LISTED[@]}"; do
    [[ -f $IMAGE_SRC/$blob && ! -L $IMAGE_SRC/$blob ]] \
      || die "export manifest names $blob, missing from the export ($IMAGE_SRC)"
    # A zero-byte tarball is an interrupted export, not an image: never hash and sign it.
    [[ -s $IMAGE_SRC/$blob ]] || die "export manifest names $blob, which is 0 bytes (broken export)"
    cp -a "$IMAGE_SRC/$blob" "$BUNDLE/images/$blob"
  done
elif [[ -d $EXPORT_DIR/images ]]; then
  cp -a "$EXPORT_DIR"/images/. "$BUNDLE/images/"
elif compgen -G "$EXPORT_DIR"/*.tar.zst >/dev/null; then
  cp -a "$EXPORT_DIR"/*.tar.zst "$BUNDLE/images/"
else
  die "no images found under $EXPORT_DIR"
fi

# Wasm: prefer export tree, else committed artifact path if present.
if [[ -f $EXPORT_DIR/wasm/my_wasm_filter.wasm ]]; then
  cp -a "$EXPORT_DIR/wasm/my_wasm_filter.wasm" "$BUNDLE/wasm/"
elif [[ -f $REPO_ROOT/config/my_wasm_filter.wasm ]]; then
  cp -a "$REPO_ROOT/config/my_wasm_filter.wasm" "$BUNDLE/wasm/"
fi

# Optional agent bytes (never applied by round-2 update).
if [[ -d $EXPORT_DIR/agent ]]; then
  cp -a "$EXPORT_DIR/agent/." "$BUNDLE/agent/"
fi

GIT_REF=${GIT_REF:-$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || true)}
[[ -n $GIT_REF ]] || die "git-ref required (pass --git-ref)"

# Build SBOM input from image digests when export manifest exists.
python3 - "$EXPORT_MANIFEST" "$SBOM_INPUT" "$RELEASE_VERSION" "$GIT_REF" "$BUNDLE" <<'PY'
import hashlib, json, os, sys, pathlib
export_manifest, out_path, release_version, git_ref, bundle = sys.argv[1:6]

def sha256_file(p: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

# The updater checks every image as the SHA-256 of its bundle file (manifest.go VerifyMemberDigests) and
# docker-loads it. export-images.sh (bundle_format 2, lib-export-image-bundle.py) writes rows
# {"image": ref, "bundle": "<stem>.tar.zst", "digest": "sha256:<registry digest>" | "tag:<tag>" | null}:
# the export digest is not a file hash, so each image's digest here is the hash of the copied file.
images = []
export = {}
if os.path.isfile(export_manifest):
    export = json.load(open(export_manifest, encoding="utf-8"))
    for img in export.get("images") or []:
        name = str(img.get("image") or img.get("name") or "").strip()
        blob = os.path.basename(str(img.get("bundle") or "").strip())
        if not name or not blob:
            raise SystemExit(f"build-update-bundle: export manifest row needs image and bundle: {img}")
        rel = f"images/{blob}"
        if any(i["bundle"] == rel for i in images):
            # Same file listed twice for the same image (the listing step refuses two names): one row,
            # so the updater loads the tarball once.
            continue
        path = pathlib.Path(bundle) / rel
        if not path.is_file():
            raise SystemExit(f"build-update-bundle: export manifest names {blob}, missing from the export")
        images.append({"name": name, "digest": "sha256:" + sha256_file(path), "bundle": rel})
    if not images:
        raise SystemExit("build-update-bundle: export manifest lists no images")
if not images:
    # Digest each tarball as sha256 of file contents (fixture / incomplete export).
    img_dir = pathlib.Path(bundle) / "images"
    for p in sorted(img_dir.glob("*")):
        if not p.is_file():
            continue
        images.append({"name": f"amastan/{p.stem}", "digest": "sha256:" + sha256_file(p), "bundle": f"images/{p.name}"})
doc = {"release_tag": release_version, "git_ref": git_ref, "images": [
    {"name": i["name"], "digest": i["digest"]} for i in images
]}
wasm = pathlib.Path(bundle) / "wasm" / "my_wasm_filter.wasm"
if wasm.is_file():
    doc.setdefault("inputs", []).append({
        "name": "config/my_wasm_filter.wasm",
        "digest": "sha256:" + sha256_file(wasm),
    })
json.dump(doc, open(out_path, "w", encoding="utf-8"), indent=2)
# Stash image list for manifest builder
json.dump(images, open(out_path + ".images", "w", encoding="utf-8"))
PY

python3 "$EMIT" --input "$SBOM_INPUT" --out-dir "$BUNDLE/sbom" --formats cyclonedx,spdx \
  || die "emit-release-sbom failed"
# Normalise SBOM filenames
if [[ -f $BUNDLE/sbom/sbom.cyclonedx.json ]]; then
  mv "$BUNDLE/sbom/sbom.cyclonedx.json" "$BUNDLE/sbom/cyclonedx.json"
fi
if [[ -f $BUNDLE/sbom/sbom.spdx.json ]]; then
  mv "$BUNDLE/sbom/sbom.spdx.json" "$BUNDLE/sbom/spdx.json"
fi

# Round 2: zero irreversible migrations.
printf '%s\n' '[]' >"$BUNDLE/migrations/manifest.json"

# Informational pubkey fingerprint file (never used to verify).
if [[ -n ${KEY:-} && -f ${KEY%.key}.pub ]]; then
  cp -a "${KEY%.key}.pub" "$BUNDLE/RELEASE.pub"
elif [[ -f $REPO_ROOT/tests/fixtures/supply-chain/cosign-stub.pub ]]; then
  # CI/stub builds only — real appliances pin a different on-box key.
  printf 'ci-stub-informational\n' >"$BUNDLE/RELEASE.pub"
else
  printf 'release-pub-informational\n' >"$BUNDLE/RELEASE.pub"
fi

python3 - "$BUNDLE" "$RELEASE_VERSION" "$GIT_REF" "$EDITION" "$SBOM_INPUT.images" "$MODES_JSON" "$WASM_LIVE" <<'PY'
import hashlib, json, os, sys, pathlib, datetime
bundle, release_version, git_ref, edition, images_path, modes_path, wasm_live = sys.argv[1:8]
images = json.load(open(images_path, encoding="utf-8"))
root = pathlib.Path(bundle)

def sha256(p: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

members = {}
size = 0
for p in root.rglob("*"):
    if not p.is_file():
        continue
    rel = str(p.relative_to(root)).replace("\\", "/")
    if rel in ("manifest.json", "manifest.json.sig"):
        continue
    members[rel] = sha256(p)
    size += p.stat().st_size

img_entries = []
for img in images:
    bundle_rel = img.get("bundle")
    if not bundle_rel:
        # match by digest file content
        dig = img["digest"].removeprefix("sha256:")
        for rel, hx in members.items():
            if rel.startswith("images/") and hx == dig:
                bundle_rel = rel
                break
    if not bundle_rel:
        raise SystemExit(f"cannot map image blob for {img}")
    img_entries.append({"name": img["name"], "digest": img["digest"], "bundle": bundle_rel})

wasm_path = "wasm/my_wasm_filter.wasm"
wasm = None
if (root / wasm_path).is_file():
    wasm = {"sha256": members[wasm_path], "path": wasm_path}

agent = None
agent_files = [r for r in members if r.startswith("agent/") and r != "agent/"]
if agent_files:
    # directory marker only
    agent = {"present": True, "path": "agent/"}

# W9 item 7 round 2 (Q-MODE): the mode a fresh image gives each installed file and each directory
# above it (update_config_paths.py --modes); the updater sets exactly these.
fresh = json.load(open(modes_path, encoding="utf-8"))
installed = sorted(r[len("config/"):] for r in members if r.startswith("config/")) + ([wasm_live] if wasm else [])
config_modes = {}
for rel in installed:
    parts = rel.split("/")
    for key in ["/".join(parts[:i]) + "/" for i in range(1, len(parts))] + [rel]:
        if key not in fresh:
            raise SystemExit(f"build-update-bundle: update_config_path_mode_unplaced:{key} (no image mode derived)")
        config_modes[key] = fresh[key]

man = {
    # W9 item 7 round 3 (Q-OLD-UPDATER): the format the updater reads (update.ManifestFormat); it
    # refuses a manifest without it, of another one, or with a field it does not know.
    "manifest_format": 1,
    "release_version": release_version,
    "git_ref": git_ref,
    "edition": edition,
    "layout": "standard",
    "created_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "images": img_entries,
    # Every file copied under config/ (UPDATE_CONFIG_PATHS), relative to the install root.
    "config_paths": sorted(r[len("config/"):] for r in members if r.startswith("config/")),
    "wasm": wasm,
    "config_modes": dict(sorted(config_modes.items())),
    "sbom": [r for r in ("sbom/cyclonedx.json", "sbom/spdx.json") if r in members],
    "migrations": [],  # round 2: zero irreversible; empty list of steps
    "agent_package": agent,
    "size_bytes": size,
    "members": members,
}
(root / "manifest.json").write_text(json.dumps(man, indent=2) + "\n", encoding="utf-8")
print(f"build-update-bundle: wrote manifest {root / 'manifest.json'}", file=sys.stderr)
PY

if [[ -n ${KEY:-} ]]; then
  "$SIGN" --key "$KEY" --artifact "$BUNDLE/manifest.json" --signature "$BUNDLE/manifest.json.sig" \
    || die "sign failed"
else
  log "WARNING: --key not set; manifest.json.sig not written (unsigned bundle)"
fi

log "wrote $BUNDLE"
printf '%s\n' "$BUNDLE"

if [[ $MAKE_TAR -eq 1 ]]; then
  TAR_OUT="$OUT_DIR/amastan-update-${EDITION}-${RELEASE_VERSION}.tar"
  # The Admin UI upload accepts POSIX ustar/pax only, regular files and directories only
  # (sidecar/app/update_upload.py, appliance-cli/internal/agent/update.go).
  if find "$BUNDLE" ! -type f ! -type d | grep -q .; then
    die "bundle holds something other than plain files and directories; refusing --tar"
  fi
  rm -f "$TAR_OUT"
  tar --format=pax --pax-option=delete=atime,delete=ctime --sort=name \
    --owner=0 --group=0 --numeric-owner -C "$BUNDLE" -cf "$TAR_OUT" . \
    || die "tar failed"
  log "wrote $TAR_OUT"
  printf '%s\n' "$TAR_OUT"
fi
