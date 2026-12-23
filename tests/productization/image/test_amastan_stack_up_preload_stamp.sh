#!/usr/bin/env bash
# amastan-stack-up with image-build preload stamp must not require bundle files on disk.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# W9-1 TEST-OVERRIDES: AMASTAN_MGMT_EGRESS_DIR / AMASTAN_HOST_FIREWALL_SCRIPT are test-gated
# (amastan-test-env-vars.list), honoured only under the disposable-VM marker: the test runs under it.
if [[ ${SWG_TEST_MARKER_INNER:-0} != 1 ]]; then
  exec env SWG_TEST_MARKER_INNER=1 "$REPO_ROOT/tests/productization/with_disposable_marker.sh" bash "${BASH_SOURCE[0]}" "$@"
fi
STACK_SRC="$REPO_ROOT/packaging/image/files/amastan-stack-up"
LIB_SRC="$REPO_ROOT/scripts/release/lib-verify-preloaded-images.sh"
STUB_DIR=$(mktemp -d)
trap 'rm -rf "$STUB_DIR"' EXIT

bash -n "$STACK_SRC"
bash -n "$LIB_SRC"

mkdir -p "$STUB_DIR/bin" "$STUB_DIR/opt/amastan" "$STUB_DIR/etc/amastan" \
  "$STUB_DIR/var/lib/amastan/images" "$STUB_DIR/opt/amastan/scripts/release"
# W2-L: stack-up reads the SSO switch with the shared reader the image ships beside it.
mkdir -p "$STUB_DIR/opt/amastan/scripts/appliance"
cp "$REPO_ROOT/scripts/appliance/lib-sso-enabled.sh" "$STUB_DIR/opt/amastan/scripts/appliance/"
# The test-env helper the stack start reads the marker with (W9-1 TEST-OVERRIDES).
mkdir -p "$STUB_DIR/opt/amastan/scripts/productization"
cp "$REPO_ROOT/scripts/productization/amastan-test-env.sh" "$STUB_DIR/opt/amastan/scripts/productization/"

# W9-1e R4j: the start refuses to run compose up without the rendered-model gate, which lives in
# the prepare library a real install tree ships. This test ran with no library: the real one,
# with every other stack-up hook removed and the preparation reduced to the image check it ran
# before (no TLS, Mongo, sidecar staging, HAProxy result or CA followers).
mkdir -p "$STUB_DIR/opt/amastan/scripts/appliance/stack-prepare"
cat >"$STUB_DIR/opt/amastan/scripts/appliance/stack-prepare/lib-stack-prepare.sh" <<EOF
source "$REPO_ROOT/scripts/appliance/stack-prepare/lib-stack-prepare.sh"
unset -f prep_ensure_upgrade_defaults amastan_stack_up_result prep_ca_followers
amastan_stack_prepare() { amastan_stack_verify_product_images; }
EOF

# SWG_COMPOSE_CMD is filled after the docker stub exists.

cat >"$STUB_DIR/var/lib/amastan/preloaded-images-manifest.json" <<'EOF'
{"images":[{"image":"amastan/sidecar:fixture@sha256:abc","bundle":"sidecar.tar.zst"}]}
EOF

printf '2026-01-01T00:00:00Z\ndigests-verified\n' >"$STUB_DIR/var/lib/amastan/images/.preload-done"

cat >"$STUB_DIR/opt/amastan/scripts/release/lib-verify-preloaded-images.sh" <<'EOF'
amastan_verify_manifest_bundle_files() { return 1; }
amastan_verify_docker_images_present() { return 0; }
amastan_verify_compose_product_images_present() { return 0; }
EOF

cat >"$STUB_DIR/bin/docker" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  compose)
    shift
  while [[ $# -gt 0 ]]; do
    if [[ "$1" == "config" ]]; then
      shift
      while [[ $# -gt 0 ]]; do shift; done
      printf '{"services":{"sidecar":{"image":"amastan/sidecar:fixture"}}}'
      exit 0
    fi
    if [[ "$1" == "up" ]]; then
      echo "COMPOSE_UP"
      exit 0
    fi
    shift
  done
  exit 2
  ;;
  image)
  shift
  if [[ "$1" == "inspect" || "$1" == "load" ]]; then
    exit 0
  fi
  ;;
esac
exit 0
EOF
chmod +x "$STUB_DIR/bin/docker"

cat >"$STUB_DIR/etc/amastan/runtime.env" <<EOF
SWG_COMPOSE_CMD="${STUB_DIR}/bin/docker compose -p swg-project -f docker-compose.yml --profile appliance"
EOF

sed \
  -e "s|^_STACK_FIXED_ROOT=/opt/amastan\$|_STACK_FIXED_ROOT=$STUB_DIR/opt/amastan|" \
  -e "s|^_STACK_FIXED_RUNTIME=/etc/amastan/runtime.env\$|_STACK_FIXED_RUNTIME=$STUB_DIR/etc/amastan/runtime.env|" \
  -e "s|^MANIFEST=\${AMASTAN_STACK_MANIFEST:-/var/lib/amastan/preloaded-images-manifest.json}|MANIFEST=\${AMASTAN_STACK_MANIFEST:-$STUB_DIR/var/lib/amastan/preloaded-images-manifest.json}|" \
  -e "s|^LOADED_STAMP=\${AMASTAN_STACK_LOADED_STAMP:-/var/lib/amastan/images/.preload-done}|LOADED_STAMP=\${AMASTAN_STACK_LOADED_STAMP:-$STUB_DIR/var/lib/amastan/images/.preload-done}|" \
  -e "s|^IMAGES_DIR=\${AMASTAN_STACK_IMAGES_DIR:-/var/lib/amastan/images}|IMAGES_DIR=\${AMASTAN_STACK_IMAGES_DIR:-$STUB_DIR/var/lib/amastan/images}|" \
  -e "s|^_STACK_FIXED_DOCKER=docker\$|_STACK_FIXED_DOCKER=$STUB_DIR/bin/docker|" \
  "$STACK_SRC" >"$STUB_DIR/stack-up"
chmod +x "$STUB_DIR/stack-up"
# Ruling W9-1 GATE-ROOT: the fixed root is a constant now; a rewrite that matched nothing would
# leave the copy on /opt/amastan. Ruling W9-1 GATE-BEFORE-SOURCE: the runtime and docker too (the
# verify library is the fixed root's, $STUB_DIR/opt/amastan/scripts/release, as before).
for want in "_STACK_FIXED_ROOT=$STUB_DIR/opt/amastan" "_STACK_FIXED_RUNTIME=$STUB_DIR/etc/amastan/runtime.env" \
  "_STACK_FIXED_DOCKER=$STUB_DIR/bin/docker" "MANIFEST=\${AMASTAN_STACK_MANIFEST:-$STUB_DIR/var/lib/amastan/preloaded-images-manifest.json}"; do
  grep -qxF "$want" "$STUB_DIR/stack-up" || {
    echo "FAIL: the stack-up copy was not rewritten to $want" >&2
    exit 1
  }
done
# W9-1e: every start makes the egress directory and runs the host firewall's verify (design
# w9-1-siem-tls item 5); keep both inside the test tree (no /run, no real firewall: egress off).
export AMASTAN_MGMT_EGRESS_DIR="$STUB_DIR/run/amastan/egress"
export AMASTAN_HOST_FIREWALL_SCRIPT="$STUB_DIR/no-host-firewall"

out=$("$STUB_DIR/stack-up" 2>&1)
[[ $out == *"COMPOSE_UP"* ]] || {
  echo "stamp path: expected compose up, got: $out" >&2
  exit 1
}

# Module off (no ai-guard service in the compose model): a leftover ai-guard container, the
# <project>_ai-guard network and the <project>_ai-guard-sock volume are all removed, by name, after
# compose up. A fake docker records every call. A used network or volume stays.
REC="$STUB_DIR/rec"; mkdir -p "$REC"
mkdir -p "$STUB_DIR/recbin"
cat >"$STUB_DIR/recbin/docker" <<'EOF'
#!/usr/bin/env bash
S="${REC_STATE:?}"
echo "$*" >>"$S/calls.log"
case "$1" in
  compose)
    shift
    while [[ $# -gt 0 ]]; do
      case "$1" in
        config) printf '{"name":"swg-project","services":{"sidecar":{"image":"amastan/sidecar:fixture"}}}'; exit 0 ;;
        up) echo COMPOSE_UP; exit 0 ;;
      esac
      shift
    done
    exit 2 ;;
  image) exit 0 ;;
  ps)
    if [[ " $* " == *" label=com.docker.compose.service=ai-guard "* ]]; then cat "$S/containers" 2>/dev/null
    elif [[ " $* " == *" volume=swg-project_ai-guard-sock "* ]]; then cat "$S/volume-users" 2>/dev/null; fi
    exit 0 ;;
  rm) exit 0 ;;
  network)
    case "$2" in
      inspect) [[ -f $S/net-exists ]] || exit 1
               if [[ " $* " == *" -f "* ]]; then cat "$S/net-containers" 2>/dev/null || echo 0; fi; exit 0 ;;
      rm) [[ -f $S/net-rm-fails ]] && exit 1; exit 0 ;;
    esac ;;
  volume)
    case "$2" in
      inspect) [[ -f $S/vol-exists ]] || exit 1; exit 0 ;;
      rm) exit 0 ;;
    esac ;;
esac
exit 0
EOF
chmod +x "$STUB_DIR/recbin/docker"
printf 'SWG_COMPOSE_CMD="%s/recbin/docker compose -p swg-project -f docker-compose.yml --profile appliance"\n' "$STUB_DIR" >"$STUB_DIR/etc/amastan/runtime-rec.env"
run_rec() { REC_STATE="$REC" AMASTAN_STACK_RUNTIME="$STUB_DIR/etc/amastan/runtime-rec.env" AMASTAN_STACK_DOCKER="$STUB_DIR/recbin/docker" "$STUB_DIR/stack-up" 2>&1; }

printf 'f00dfeedcafe0123\n' >"$REC/containers"; echo 0 >"$REC/net-containers"
touch "$REC/net-exists" "$REC/vol-exists"
: >"$REC/calls.log"
out=$(run_rec) || { echo "leftover cleanup: run failed: $out" >&2; exit 1; }
for want in "rm -f f00dfeedcafe0123" "network rm swg-project_ai-guard" "volume rm swg-project_ai-guard-sock"; do
  grep -qxF "$want" "$REC/calls.log" || { echo "leftover cleanup: missing call '$want': $(paste -sd'|' "$REC/calls.log")" >&2; exit 1; }
done
grep -qE 'prune|volume rm -a' "$REC/calls.log" && { echo "leftover cleanup: prune or wildcard used" >&2; exit 1; }
[[ $out == *"removed the leftover ai-guard network"* && $out == *"removed the leftover ai-guard socket volume"* ]] || {
  echo "leftover cleanup: missing log lines: $out" >&2; exit 1; }
up_line=$(grep -n '^compose .* up' "$REC/calls.log" | head -n1 | cut -d: -f1)
rm_line=$(grep -n '^network rm' "$REC/calls.log" | head -n1 | cut -d: -f1)
[[ -n $up_line && -n $rm_line ]] && ((up_line < rm_line)) || { echo "leftover cleanup: network removed before compose up" >&2; exit 1; }

# Still in use: the network and the volume stay, and the start still succeeds.
echo 2 >"$REC/net-containers"; printf 'abc123\n' >"$REC/volume-users"; : >"$REC/containers"
: >"$REC/calls.log"
out=$(run_rec) || { echo "in-use leftover: run failed: $out" >&2; exit 1; }
grep -qE '^(network|volume) rm' "$REC/calls.log" && { echo "in-use network or volume removed" >&2; exit 1; }
# A failing removal is a warning, not a failed start.
echo 0 >"$REC/net-containers"; : >"$REC/volume-users"; touch "$REC/net-rm-fails"
out=$(run_rec) || { echo "failing removal made the start fail: $out" >&2; exit 1; }
[[ $out == *"WARNING: ai_guard is off but the leftover ai-guard network was not removed"* ]] || { echo "no warning: $out" >&2; exit 1; }
echo "PASS: module off removes the ai-guard container, network and volume (only when unused)"

# No stamp and no bundles must fail.
rm -f "$STUB_DIR/var/lib/amastan/images/.preload-done"
if "$STUB_DIR/stack-up" >/dev/null 2>"$STUB_DIR/err.txt"; then
  echo "expected failure without stamp or bundles" >&2
  exit 1
fi
grep -qE 'no \*\.tar\.zst|manifest/bundle mismatch' "$STUB_DIR/err.txt"

echo "OK: amastan-stack-up preload stamp tests"