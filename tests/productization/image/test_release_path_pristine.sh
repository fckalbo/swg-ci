#!/usr/bin/env bash
# The release-path runner (scripts/ci/release-path-pristine.sh) must fail when the pristine
# export cannot render: one secrets stub removed (as QA's build did on 2d8c65e5).
# Without Docker this self-test cannot decide that case — never report OK for it.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
RUNNER="$REPO_ROOT/scripts/ci/release-path-pristine.sh"
ME=test_release_path_pristine
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
note() { printf '%s: %s\n' "$ME" "$*"; }

[[ -x $RUNNER || -f $RUNNER ]] || die "missing $RUNNER (W3-A release-path runner)"

out=$(mktemp)
NODOCKER_BIN=$(mktemp -d)
trap 'rm -f "$out"; rm -rf "$NODOCKER_BIN"' EXIT

# Without Docker we cannot exercise the secrets-drop / compose failure path (the runner
# dies on "docker is required" before AMASTAN_RELEASE_PATH_DROP_SECRET is applied).
# Do not treat a bare FAIL as proof of the cert-rotator case — say we cannot decide.
if ! command -v docker >/dev/null 2>&1; then
  note "cannot decide: docker is required to assert the cert-rotator.env / missing-secret failure"
  # Also show the runner still fails closed without docker (not green). PATH=/usr/bin:/bin
  # does not hide /usr/bin/docker, so link every executable of /usr/bin and /bin except
  # docker and docker-* into one dir and use that dir alone as PATH.
  declare -A nodocker_seen=()
  nodocker_links=()
  for f in /usr/bin/* /bin/*; do
    b=${f##*/}
    case $b in docker | docker-*) continue ;; esac
    [[ -x $f && ! -d $f && -z ${nodocker_seen[$b]:-} ]] || continue
    nodocker_seen[$b]=1
    nodocker_links+=("$f")
  done
  ln -s -t "$NODOCKER_BIN" "${nodocker_links[@]}"
  [[ -z $(PATH="$NODOCKER_BIN"; command -v docker 2>/dev/null) ]] || die "docker still on the hidden PATH"
  if PATH="$NODOCKER_BIN" bash "$RUNNER" >"$out" 2>&1; then
    sed 's/^/    /' "$out" >&2
    die "runner passed without docker in PATH"
  fi
  grep -qiE 'docker is required|docker compose is required|docker buildx is required' "$out" || {
    sed 's/^/    /' "$out" >&2
    die "runner failed without docker but did not name the missing docker tool"
  }
  exit 2
fi

# 1. With Docker: dropping secrets/cert-rotator.env must fail naming that stub (or compose's
#    env-file error). A generic FAIL line alone is not acceptance.
if AMASTAN_RELEASE_PATH_DROP_SECRET=cert-rotator.env bash "$RUNNER" >"$out" 2>&1; then
  sed 's/^/    /' "$out" >&2
  die "runner passed although secrets/cert-rotator.env was dropped (want a render failure)"
fi
grep -qiE 'cert-rotator\.env' "$out" || {
  sed 's/^/    /' "$out" >&2
  die "runner failed, but output did not name cert-rotator.env (hollow FAIL is not acceptance)"
}
note "ok: runner fails naming cert-rotator.env when that secrets stub is dropped"

# 2. With docker: the runner must pass on HEAD (batch-1 programme head).
if ! bash "$RUNNER" >"$out" 2>&1; then
  sed 's/^/    /' "$out" >&2
  die "runner failed on HEAD"
fi
grep -qiE 'SKIP: docker not installed' "$out" && {
  sed 's/^/    /' "$out" >&2
  die "runner printed a silent-skip line"
}
tail -n1 "$out" | grep -q . || die "runner printed no last line"
note "ok: runner passes on HEAD"
note "OK: $(tail -n1 "$out")"
