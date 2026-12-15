#!/usr/bin/env bash
# W4-CI / F-145: under AMASTAN_REQUIRE_LIVE=1, soft-SKIP when Docker / compose / a
# required local image / an unusable daemon is missing must become FAIL (exit
# non-zero). Without the gate env, SKIP exit 0 remains.
#
# PATH=/usr/bin:/bin does NOT hide docker when it lives at /usr/bin/docker (host gate).
# Build a bin dir that links every executable of /usr/bin and /bin except docker*, and
# use that dir alone as PATH (same pattern as
# tests/productization/image/test_verify_image_digests_require_live.sh).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/w4ci-hygiene.XXXXXX")"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

NODOCKER_BIN="$WORK/nodocker"
mkdir -p "$NODOCKER_BIN"

declare -A nodocker_seen=()
nodocker_links=()
for f in /usr/bin/* /bin/*; do
  b=${f##*/}
  case $b in docker | docker-*) continue ;; esac
  [[ -x $f && ! -d $f && -z ${nodocker_seen[$b]:-} ]] || continue
  nodocker_seen[$b]=1
  nodocker_links+=("$f")
done
if [[ ${#nodocker_links[@]} -gt 0 ]]; then
  ln -s -t "$NODOCKER_BIN" "${nodocker_links[@]}"
fi
EMPTY_PATH="$NODOCKER_BIN"
if PATH="$EMPTY_PATH" command -v docker >/dev/null 2>&1; then
  echo "FAIL: docker still on the hidden PATH ($EMPTY_PATH)" >&2
  PATH="$EMPTY_PATH" command -v docker >&2 || true
  exit 1
fi

# PATH with a controllable fake `docker` (and optional fake `sudo`) plus the same
# non-docker tools as EMPTY_PATH.
link_tools_into() {
  local dest="$1"
  mkdir -p "$dest"
  if [[ ${#nodocker_links[@]} -gt 0 ]]; then
    ln -s -t "$dest" "${nodocker_links[@]}"
  fi
}

run_with_nodocker_path() {
  local script="$1"
  shift
  env -i \
    PATH="$EMPTY_PATH" \
    HOME="${HOME:-/tmp}" \
    TMPDIR="${TMPDIR:-/tmp}" \
    "$@" \
    bash "$script"
}

expect_nonzero_under_require_live() {
  local script="$1"
  local name
  name="$(basename "$script")"
  set +e
  out="$(run_with_nodocker_path "$script" AMASTAN_REQUIRE_LIVE=1 2>&1)"
  rc=$?
  set -e
  if [[ "$rc" -eq 0 ]]; then
    echo "FAIL: $name exited 0 under AMASTAN_REQUIRE_LIVE=1 without docker" >&2
    echo "$out" >&2
    exit 1
  fi
  if ! printf '%s' "$out" | grep -qiE 'FAIL|AMASTAN_REQUIRE_LIVE|docker'; then
    echo "FAIL: $name non-zero but message does not name the missing tool / gate" >&2
    echo "$out" >&2
    exit 1
  fi
  echo "OK: $name fails under REQUIRE_LIVE without docker (rc=$rc)"
}

# Keep today's soft-SKIP when the gate env is unset (PATH still lacks docker).
expect_skip_without_require_live() {
  local script="$1"
  local name
  name="$(basename "$script")"
  set +e
  out="$(run_with_nodocker_path "$script" 2>&1)"
  rc=$?
  set -e
  if [[ "$rc" -ne 0 ]]; then
    echo "FAIL: $name must exit 0 (SKIP) without AMASTAN_REQUIRE_LIVE when docker is missing" >&2
    echo "$out" >&2
    exit 1
  fi
  if ! printf '%s' "$out" | grep -qiE 'SKIP:.*docker'; then
    echo "FAIL: $name exit 0 without REQUIRE_LIVE but no SKIP: docker message" >&2
    echo "$out" >&2
    exit 1
  fi
  echo "OK: $name soft-SKIPs without REQUIRE_LIVE when docker is missing (rc=0)"
}

# --- scripts/ci: missing CLI (unchanged) ---
expect_nonzero_under_require_live "${ROOT}/scripts/ci/test-nginx-https-response-headers.sh"
expect_skip_without_require_live "${ROOT}/scripts/ci/test-nginx-https-response-headers.sh"
expect_nonzero_under_require_live "${ROOT}/scripts/ci/test-admin-ui-cert-mount-rotation.sh"
expect_skip_without_require_live "${ROOT}/scripts/ci/test-admin-ui-cert-mount-rotation.sh"

# --- nginx: CLI present but daemon/runtime unusable (review P3 / w4-ci-r3 product fix) ---
DAEMON_BIN="$WORK/daemon-bin"
link_tools_into "$DAEMON_BIN"
# Hide real sudo so passwordless `sudo -n docker info` cannot resurrect a real daemon.
rm -f "$DAEMON_BIN/sudo"
cat >"$DAEMON_BIN/sudo" <<'EOF'
#!/bin/bash
exit 1
EOF
chmod +x "$DAEMON_BIN/sudo"
cat >"$DAEMON_BIN/docker" <<'EOF'
#!/bin/bash
# Fake CLI that cannot reach a daemon (docker info fails).
case "${1:-}" in
  info)
    echo "Cannot connect to the Docker daemon" >&2
    exit 1
    ;;
  *)
    echo "fake-docker(daemon-unusable): unhandled: $*" >&2
    exit 1
    ;;
esac
EOF
chmod +x "$DAEMON_BIN/docker"

set +e
out="$(
  env -i \
    PATH="$DAEMON_BIN" \
    HOME="${HOME:-/tmp}" \
    TMPDIR="${TMPDIR:-/tmp}" \
    AMASTAN_REQUIRE_LIVE=1 \
    bash "${ROOT}/scripts/ci/test-nginx-https-response-headers.sh" 2>&1
)"
rc=$?
set -e
if [[ "$rc" -eq 0 ]]; then
  echo "FAIL: test-nginx-https-response-headers.sh exited 0 under REQUIRE_LIVE with unusable daemon" >&2
  echo "$out" >&2
  exit 1
fi
if ! printf '%s' "$out" | grep -qiE 'FAIL:.*AMASTAN_REQUIRE_LIVE=1.*daemon|FAIL:.*daemon/container runtime'; then
  echo "FAIL: nginx daemon-unusable case non-zero but message does not name the daemon gate" >&2
  echo "$out" >&2
  exit 1
fi
echo "OK: test-nginx-https-response-headers.sh fails under REQUIRE_LIVE when daemon is unusable (rc=$rc)"

# --- compose bind sources: missing docker compose ---
COMPOSE_BIND="${ROOT}/tests/productization/test_compose_bind_sources.sh"
set +e
out="$(run_with_nodocker_path "$COMPOSE_BIND" AMASTAN_REQUIRE_LIVE=1 2>&1)"
rc=$?
set -e
if [[ "$rc" -eq 0 ]]; then
  echo "FAIL: test_compose_bind_sources.sh exited 0 under AMASTAN_REQUIRE_LIVE=1 without docker compose" >&2
  echo "$out" >&2
  exit 1
fi
if ! printf '%s' "$out" | grep -qiE 'FAIL:.*AMASTAN_REQUIRE_LIVE=1|FAIL:.*docker compose'; then
  echo "FAIL: test_compose_bind_sources.sh non-zero but message does not name REQUIRE_LIVE / docker compose" >&2
  echo "$out" >&2
  exit 1
fi
echo "OK: test_compose_bind_sources.sh fails under REQUIRE_LIVE without docker compose (rc=$rc)"

set +e
out="$(run_with_nodocker_path "$COMPOSE_BIND" 2>&1)"
rc=$?
set -e
if [[ "$rc" -ne 0 ]]; then
  echo "FAIL: test_compose_bind_sources.sh must exit 0 (SKIP) without REQUIRE_LIVE when docker compose is missing" >&2
  echo "$out" >&2
  exit 1
fi
if ! printf '%s' "$out" | grep -qiE 'SKIP:.*docker compose'; then
  echo "FAIL: test_compose_bind_sources.sh exit 0 without REQUIRE_LIVE but no SKIP: docker compose message" >&2
  echo "$out" >&2
  exit 1
fi
echo "OK: test_compose_bind_sources.sh soft-SKIPs without REQUIRE_LIVE when docker compose is missing (rc=0)"

# --- ai-guard e2e: local image missing (fake docker whose `image inspect` fails) ---
# Builds are skipped via non-:dev tags / argv / AI_GUARD_E2E_IMAGE so we hit the inspect loop.
# Cleanup trap runs on EXIT: fake docker must no-op rm/ps/network/volume so soft-SKIP stays exit 0.
AIGUARD_BIN="$WORK/aiguard-bin"
link_tools_into "$AIGUARD_BIN"
cat >"$AIGUARD_BIN/docker" <<'EOF'
#!/bin/bash
# Minimal fake: images empty; image inspect always fails; cleanup verbs succeed.
cmd="${1:-}"
case "$cmd" in
  images)
    exit 0
    ;;
  image)
    if [[ "${2:-}" == "inspect" ]]; then
      echo "Error: No such image: ${*:3}" >&2
      exit 1
    fi
    echo "fake-docker(aiguard): unhandled image subcommand: $*" >&2
    exit 1
    ;;
  rm|network|volume|ps)
    exit 0
    ;;
  *)
    echo "fake-docker(aiguard): unhandled: $*" >&2
    exit 1
    ;;
esac
EOF
chmod +x "$AIGUARD_BIN/docker"

run_aiguard_with_fake_docker() {
  # Extra "$@" must be env assignments for env(1) (e.g. AMASTAN_REQUIRE_LIVE=1).
  env -i \
    PATH="$AIGUARD_BIN" \
    HOME="${HOME:-/tmp}" \
    TMPDIR="${TMPDIR:-/tmp}" \
    E2E_ENVOY_IMAGE=amastan/envoy:missing \
    AI_GUARD_E2E_IMAGE=amastan/ai-guard:missing \
    "$@" \
    bash "${ROOT}/tests/productization/ai-guard-e2e/run.sh" \
    amastan/tls-bump:missing
}

set +e
out="$(run_aiguard_with_fake_docker AMASTAN_REQUIRE_LIVE=1 2>&1)"
rc=$?
set -e
if [[ "$rc" -eq 0 ]]; then
  echo "FAIL: ai-guard-e2e/run.sh exited 0 under AMASTAN_REQUIRE_LIVE=1 when image inspect fails" >&2
  echo "$out" >&2
  exit 1
fi
if ! printf '%s' "$out" | grep -qiE 'FAIL:.*AMASTAN_REQUIRE_LIVE=1|FAIL:.*image not available'; then
  echo "FAIL: ai-guard-e2e/run.sh non-zero but message does not name REQUIRE_LIVE / missing image" >&2
  echo "$out" >&2
  exit 1
fi
echo "OK: ai-guard-e2e/run.sh fails under REQUIRE_LIVE when image inspect fails (rc=$rc)"

set +e
out="$(run_aiguard_with_fake_docker 2>&1)"
rc=$?
set -e
if [[ "$rc" -ne 0 ]]; then
  echo "FAIL: ai-guard-e2e/run.sh must exit 0 (SKIP) without REQUIRE_LIVE when image inspect fails" >&2
  echo "$out" >&2
  exit 1
fi
if ! printf '%s' "$out" | grep -qiE 'SKIP:.*image not available'; then
  echo "FAIL: ai-guard-e2e/run.sh exit 0 without REQUIRE_LIVE but no SKIP: image message" >&2
  echo "$out" >&2
  exit 1
fi
echo "OK: ai-guard-e2e/run.sh soft-SKIPs without REQUIRE_LIVE when image inspect fails (rc=0)"

echo "OK: test-hygiene-require-live.sh"
