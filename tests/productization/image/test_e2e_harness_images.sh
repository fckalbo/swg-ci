#!/usr/bin/env bash
# The two end-to-end harnesses (tests/productization/ai-guard-e2e/run.sh and tls-inspection-e2e/run.sh) test
# this tree's images: each builds the TLS bump (Dockerfile.tls-bump), and the AI-guard one the guard
# (ai-guard/Dockerfile), itself, under a tag only the harnesses write. They never run amastan/ai-guard:dev or
# amastan/tls-bump:dev, which are whatever tree last built those tags on the host: a guard from another branch
# failed check 1 with "0 new events", and the bump predated a change to it (2026-12-01). A build that fails is
# a FAIL, not a SKIP. The override (AI_GUARD_E2E_IMAGE, the first argument for the bump) still replaces the
# image, and then nothing is built for it. The HTTPS inspection harness also fails, with the command that
# gets the image, when an image it needs is not on the host: it used to print SKIP and exit 0, which
# looks green and proves nothing (the AI-guard harness still skips there; not changed here). The sidecar image that lends check 29b its Python packages is chosen
# the same way on every run and named in the output.
# A fake docker records each call; a harness stops at its own "image not available" line, so nothing runs.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
AIG="$REPO_ROOT/tests/productization/ai-guard-e2e/run.sh"
TLS="$REPO_ROOT/tests/productization/tls-inspection-e2e/run.sh"
GUARD_BUILD="build -q --pull=false -f $REPO_ROOT/ai-guard/Dockerfile -t amastan/ai-guard:e2e $REPO_ROOT"
BUMP_BUILD="build -q --pull=false -f $REPO_ROOT/Dockerfile.tls-bump -t amastan/tls-bump:e2e $REPO_ROOT"

die() { printf 'test_e2e_harness_images: %s\n' "$*" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin" "$tmp/work"
# Every call succeeds and prints nothing, except: `images` lists FAKE_SIDECAR_IMAGES, an image whose name
# holds FAKE_MISSING is not "available locally" (the harness stops there, naming the image it would run), and
# a build whose arguments hold FAKE_BUILD_FAILS fails.
cat >"$tmp/bin/docker" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$FAKE_DOCKER_LOG"
if [[ $1 == build && -n ${FAKE_BUILD_FAILS:-} && $* == *"$FAKE_BUILD_FAILS"* ]]; then exit 1; fi
if [[ $1 == images ]]; then printf '%s' "${FAKE_SIDECAR_IMAGES:-}"; exit 0; fi
if [[ $1 == image && $2 == inspect && $# -eq 3 && $3 == *"${FAKE_MISSING:-no-such-name}"* ]]; then exit 1; fi
exit 0
EOF
chmod +x "$tmp/bin/docker"

harness() {   # <run.sh> [VAR=value ...] [-- harness arguments]; sets rc, out and calls
  local script=$1 envs=()
  shift
  while (($#)) && [[ $1 != -- ]]; do envs+=("$1"); shift; done
  if (($#)); then shift; fi
  : >"$tmp/calls"
  rc=0
  out=$(env -u AI_GUARD_E2E_IMAGE -u AI_GUARD_E2E_SIDECAR_IMAGE -u E2E_KEEP -u E2E_ENVOY_IMAGE PATH="$tmp/bin:$PATH" \
    TMPDIR="$tmp/work" FAKE_DOCKER_LOG="$tmp/calls" "${envs[@]}" bash "$script" "$@" 2>&1) || rc=$?
  calls=$(cat "$tmp/calls")
}
has_call() { grep -qxF -- "$1" <<<"$calls"; }
has_line() { grep -qxF -- "$1" <<<"$out"; }
no_dev() {   # neither harness may touch the two tags another tree may have built
  if grep -qE 'amastan/(ai-guard|tls-bump):dev' <<<"$calls$out"; then
    die "$1 still touches amastan/ai-guard:dev or amastan/tls-bump:dev: $calls $out"
  fi
}
no_inspect() { if grep -q '^image inspect ' <<<"$calls"; then die "$1: the harness went on after a failed build: $calls"; fi; }

# ---- AI-guard harness
# 1. Default: the guard and the bump are built from this tree, and those builds are the images it runs.
harness "$AIG" FAKE_MISSING=ai-guard
[[ $rc -eq 0 ]] || die "ai-guard default run with no guard image available: exit $rc, want the harness's SKIP: $out"
has_call "$GUARD_BUILD" || die "ai-guard: the guard is not built from this tree (want: docker $GUARD_BUILD): $calls"
has_call "$BUMP_BUILD" || die "ai-guard: the bump is not built from this tree (want: docker $BUMP_BUILD): $calls"
has_call 'image inspect amastan/tls-bump:e2e' ||
  die "ai-guard: the bump it built (amastan/tls-bump:e2e) is not the one it runs: $calls"
has_line 'SKIP: image not available locally: amastan/ai-guard:e2e' ||
  die "ai-guard: the guard it built (amastan/ai-guard:e2e) is not the one it runs: $out"
no_dev "ai-guard (default)"

# 2. A build that fails stops the harness with a failure, before any image is used.
harness "$AIG" FAKE_BUILD_FAILS=ai-guard/Dockerfile
[[ $rc -ne 0 ]] || die "ai-guard: a failed guard build must fail the harness (exit 0): $out"
grep -qF 'FAIL: cannot build amastan/ai-guard:e2e' <<<"$out" || die "ai-guard: a failed guard build does not say so: $out"
no_inspect "ai-guard (guard build fails)"
harness "$AIG" FAKE_BUILD_FAILS=Dockerfile.tls-bump
[[ $rc -ne 0 ]] || die "ai-guard: a failed bump build must fail the harness (exit 0): $out"
grep -qF 'FAIL: cannot build amastan/tls-bump:e2e' <<<"$out" || die "ai-guard: a failed bump build does not say so: $out"
no_inspect "ai-guard (bump build fails)"

# 3. The overrides (to prove a check can fail): that image, and no build for it.
harness "$AIG" FAKE_MISSING=other-guard AI_GUARD_E2E_IMAGE=example.invalid/other-guard:1
[[ $rc -eq 0 ]] || die "ai-guard guard override: exit $rc: $out"
if grep -qF 'ai-guard/Dockerfile' <<<"$calls"; then die "AI_GUARD_E2E_IMAGE is set but the harness built a guard: $calls"; fi
has_line 'SKIP: image not available locally: example.invalid/other-guard:1' ||
  die "AI_GUARD_E2E_IMAGE is not the guard image the harness runs: $out"
harness "$AIG" FAKE_MISSING=other-bump -- example.invalid/other-bump:1
[[ $rc -eq 0 ]] || die "ai-guard bump override: exit $rc: $out"
if grep -qF 'Dockerfile.tls-bump' <<<"$calls"; then die "ai-guard: a bump image was named but the harness built one: $calls"; fi
has_line 'SKIP: image not available locally: example.invalid/other-bump:1' ||
  die "ai-guard: the bump image named as the first argument is not the one it runs: $out"
no_dev "ai-guard (bump override)"

# 4. Check 29b's packages: one sidecar image, the same on every run, named in the output. Newest first; an image
#    of a commit this tree descends from with the same sidecar/requirements.txt wins over a newer unknown one.
unknown_a=amastan/sidecar:00000000000000000000000000000000000000aa
unknown_b=amastan/sidecar:00000000000000000000000000000000000000bb
listing=$(printf '2026-01-02 10:00:00 +0000 UTC\t%s\n2026-01-03 10:00:00 +0000 UTC\t%s\n' "$unknown_a" "$unknown_b")
harness "$AIG" FAKE_MISSING=ai-guard "FAKE_SIDECAR_IMAGES=$listing"
has_line "29b packages: $unknown_b (created unknown; the newest local one, NOT checked against this tree's sidecar/requirements.txt)" ||
  die "29b: with only unknown sidecar images the newest must be used and said to be unchecked: $out"
if head_sha=$(git -C "$REPO_ROOT" rev-parse --verify -q 'HEAD^{commit}' 2>/dev/null) &&
   git -C "$REPO_ROOT" diff --quiet HEAD -- sidecar/requirements.txt 2>/dev/null; then
  listing=$(printf '%s\n2026-01-01 10:00:00 +0000 UTC\tamastan/sidecar:%s\n' "$listing" "$head_sha")
  harness "$AIG" FAKE_MISSING=ai-guard "FAKE_SIDECAR_IMAGES=$listing"
  has_line "29b packages: amastan/sidecar:$head_sha (created unknown; the newest one built from a commit of this branch with this tree's sidecar/requirements.txt)" ||
    die "29b: an older image of this tree's own commit must win over newer unknown ones: $out"
else
  echo "note: not a git checkout (or sidecar/requirements.txt is modified): the 29b pick by commit is not checked"
fi
harness "$AIG" FAKE_MISSING=ai-guard "FAKE_SIDECAR_IMAGES=$listing" AI_GUARD_E2E_SIDECAR_IMAGE=example.invalid/sidecar:1
has_line '29b packages: example.invalid/sidecar:1 (created unknown; named by AI_GUARD_E2E_SIDECAR_IMAGE)' ||
  die "29b: AI_GUARD_E2E_SIDECAR_IMAGE is not the image used: $out"

# ---- HTTPS inspection harness
# 5. Default: the bump is built from this tree and that build is the image it runs. An image that is
#    not on the host is a failure that names the command to get it, never a SKIP with exit 0.
no_skip() { if grep -q 'SKIP' <<<"$out"; then die "$1: the harness skips instead of failing: $out"; fi; }
harness "$TLS" FAKE_MISSING=tls-bump
[[ $rc -ne 0 ]] || die "tls default run with no bump image available must fail, not exit 0: $out"
has_call "$BUMP_BUILD" || die "tls: the bump is not built from this tree (want: docker $BUMP_BUILD): $calls"
has_line "FAIL: image not available locally: amastan/tls-bump:e2e (get it with: docker build -f $REPO_ROOT/Dockerfile.tls-bump -t amastan/tls-bump:e2e $REPO_ROOT)" ||
  die "tls: the bump it built (amastan/tls-bump:e2e) is not the one it runs, or the failure does not name the build command: $out"
no_skip "tls (bump not available)"
no_dev "tls (default)"
harness "$TLS" FAKE_MISSING=amastan/envoy
[[ $rc -ne 0 ]] || die "tls run with no Envoy image available must fail, not exit 0: $out"
has_line "FAIL: image not available locally: amastan/envoy:dev (get it with: docker build -f $REPO_ROOT/Dockerfile.envoy -t amastan/envoy:dev $REPO_ROOT)" ||
  die "tls: a missing Envoy image does not fail with the build command: $out"
no_skip "tls (Envoy not available)"
harness "$TLS" FAKE_MISSING=python:
[[ $rc -ne 0 ]] || die "tls run with no python image available must fail, not exit 0: $out"
grep -qE '^FAIL: image not available locally: python:3\.12-alpine@sha256:[0-9a-f]{64} \(get it with: docker pull python:3\.12-alpine@sha256:[0-9a-f]{64}\)$' <<<"$out" ||
  die "tls: a missing python image does not fail with the pull command: $out"
no_skip "tls (python not available)"

# 6. A bump build that fails stops the harness with a failure, before any image is used.
harness "$TLS" FAKE_BUILD_FAILS=Dockerfile.tls-bump
[[ $rc -ne 0 ]] || die "tls: a failed bump build must fail the harness (exit 0): $out"
grep -qF 'FAIL: cannot build amastan/tls-bump:e2e' <<<"$out" || die "tls: a failed bump build does not say so: $out"
no_inspect "tls (bump build fails)"

# 7. A bump image named as the first argument: that image, and no bump build. Not on the host: a failure.
harness "$TLS" FAKE_MISSING=other-bump -- example.invalid/other-bump:1
[[ $rc -ne 0 ]] || die "tls bump override with an image that is not available must fail, not exit 0: $out"
if grep -qF 'Dockerfile.tls-bump' <<<"$calls"; then die "tls: a bump image was named but the harness built one: $calls"; fi
has_line 'FAIL: image not available locally: example.invalid/other-bump:1 (get it with: an image named to this harness: build or pull it first)' ||
  die "tls: the bump image named as the first argument is not the one it runs: $out"
no_skip "tls (bump override)"
no_dev "tls (bump override)"

echo "OK: test_e2e_harness_images"
