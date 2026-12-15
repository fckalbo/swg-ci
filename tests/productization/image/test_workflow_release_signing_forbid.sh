#!/usr/bin/env bash
# W4-S / F-024: jobs that call sign-release-blob must set AMASTAN_RELEASE_SIGNING=forbid.
# Checker must parse YAML (job-level env only); decoys / run: text / comments never satisfy it.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
CHECK="$REPO_ROOT/scripts/release/check-workflow-release-signing-forbid.sh"
WF_DIR="$REPO_ROOT/.github/workflows"

die() { printf 'test_workflow_release_signing_forbid: %s\n' "$*" >&2; exit 1; }

[[ -x $CHECK ]] || die "missing executable $CHECK"
[[ -d $WF_DIR ]] || die "missing $WF_DIR"

"$CHECK" --workflows-dir "$WF_DIR" || die "check-workflow-release-signing-forbid failed on repo workflows"

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
mkdir -p "$tmpdir/bad" "$tmpdir/good" "$tmpdir/decoy" "$tmpdir/runline" "$tmpdir/comment" "$tmpdir/override-nomktemp"

# Synthetic job calls the signer without forbid → must fail (pins-style static check).
cat >"$tmpdir/bad/bad.yml" <<'YAML'
name: bad-signer
on: push
permissions:
  contents: read
jobs:
  supply:
    runs-on: ubuntu-latest
    steps:
      - run: bash scripts/release/sign-release-blob.sh --key k --artifact a --signature s
YAML
set +e
out=$("$CHECK" --workflows-dir "$tmpdir/bad" 2>&1)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "checker must reject signer job without AMASTAN_RELEASE_SIGNING=forbid (got exit 0)"
printf '%s\n' "$out" | grep -q MISSING_FORBID || die "expected MISSING_FORBID in checker output"

# Same job with job-level forbid + stub override that mints a throwaway key with mktemp → pass.
cat >"$tmpdir/good/good.yml" <<'YAML'
name: good-signer
on: push
permissions:
  contents: read
jobs:
  supply:
    runs-on: ubuntu-latest
    env:
      AMASTAN_RELEASE_SIGNING: forbid
    steps:
      - name: Stub sign (throwaway key only)
        env:
          AMASTAN_RELEASE_SIGNING: ""
        run: |
          stub_dir=$(mktemp -d)
          bash scripts/release/sign-release-blob.sh --key "$stub_dir/k" --artifact a --signature s
YAML
"$CHECK" --workflows-dir "$tmpdir/good" || die "checker must accept signer job with job-level forbid + mktemp stub override"

# Bypass: decoy step sets forbid while the signing step has no job-level forbid → must fail.
cat >"$tmpdir/decoy/decoy.yml" <<'YAML'
name: decoy-forbid
on: push
permissions:
  contents: read
jobs:
  supply:
    runs-on: ubuntu-latest
    steps:
      - name: Decoy forbid (must not satisfy job-level requirement)
        env:
          AMASTAN_RELEASE_SIGNING: forbid
        run: echo decoy
      - name: Sign without job forbid
        run: bash scripts/release/sign-release-blob.sh --key k --artifact a --signature s
YAML
set +e
out=$("$CHECK" --workflows-dir "$tmpdir/decoy" 2>&1)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "checker must reject decoy step-level forbid (got exit 0)"
printf '%s\n' "$out" | grep -q MISSING_FORBID || die "expected MISSING_FORBID for decoy forbid bypass, got: $out"

# Bypass: bare AMASTAN_RELEASE_SIGNING: forbid inside run: | text → must fail.
cat >"$tmpdir/runline/runline.yml" <<'YAML'
name: runline-forbid
on: push
permissions:
  contents: read
jobs:
  supply:
    runs-on: ubuntu-latest
    steps:
      - run: |
          AMASTAN_RELEASE_SIGNING: forbid
          bash scripts/release/sign-release-blob.sh --key k --artifact a --signature s
YAML
set +e
out=$("$CHECK" --workflows-dir "$tmpdir/runline" 2>&1)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "checker must reject forbid that only appears inside run: text (got exit 0)"
printf '%s\n' "$out" | grep -q MISSING_FORBID || die "expected MISSING_FORBID for run: text bypass, got: $out"

# Comment-only forbid must not satisfy the checker.
cat >"$tmpdir/comment/comment.yml" <<'YAML'
name: comment-forbid
on: push
permissions:
  contents: read
jobs:
  supply:
    runs-on: ubuntu-latest
    # AMASTAN_RELEASE_SIGNING: forbid
    steps:
      - run: bash scripts/release/sign-release-blob.sh --key k --artifact a --signature s
YAML
set +e
out=$("$CHECK" --workflows-dir "$tmpdir/comment" 2>&1)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "checker must reject comment-only forbid (got exit 0)"
printf '%s\n' "$out" | grep -q MISSING_FORBID || die "expected MISSING_FORBID for comment-only forbid, got: $out"

# Stub override without mktemp in the same step → must fail (throwaway key binding).
cat >"$tmpdir/override-nomktemp/nomktemp.yml" <<'YAML'
name: override-without-mktemp
on: push
permissions:
  contents: read
jobs:
  supply:
    runs-on: ubuntu-latest
    env:
      AMASTAN_RELEASE_SIGNING: forbid
    steps:
      - name: Stub override without minting a throwaway key
        env:
          AMASTAN_RELEASE_SIGNING: ""
        run: bash scripts/release/sign-release-blob.sh --key /tmp/not-throwaway.key --artifact a --signature s
YAML
set +e
out=$("$CHECK" --workflows-dir "$tmpdir/override-nomktemp" 2>&1)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "checker must reject stub override without mktemp in the same step (got exit 0)"
printf '%s\n' "$out" | grep -qiE 'mktemp|STUB_OVERRIDE|throwaway' \
  || die "expected mktemp/stub-override failure message, got: $out"

printf 'test_workflow_release_signing_forbid: OK\n'
