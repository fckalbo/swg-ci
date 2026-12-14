#!/usr/bin/env bash
# build-images.sh must build amastan/tls-bump from Dockerfile.tls-bump, and that
# Dockerfile must stay a static, digest-pinned, non-root, shell-less image.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
BF="$REPO_ROOT/scripts/release/build-images.sh"
DF="$REPO_ROOT/Dockerfile.tls-bump"

die() { printf 'test_build_images_tls_bump: %s\n' "$*" >&2; exit 1; }

[[ -f $DF ]] || die "Dockerfile.tls-bump missing"
grep -qE '^if want tls-bump; then$' "$BF" || die "build-images.sh does not gate tls-bump on want"
grep -qE '^[[:space:]]+build_one tls-bump \. Dockerfile\.tls-bump$' "$BF" ||
  die "build-images.sh must run: build_one tls-bump . Dockerfile.tls-bump"
grep -q 'amastan/tls-bump:<sha>' "$BF" || die "usage text does not list amastan/tls-bump:<sha>"

froms=$(grep -E '^FROM ' "$DF")
[[ $(wc -l <<<"$froms") -eq 2 ]] || die "expected exactly two FROM lines (build + final)"
while IFS= read -r line; do
  [[ $line =~ @sha256:[0-9a-f]{64} ]] || die "base image not pinned by digest: $line"
done <<<"$froms"
tail -n1 <<<"$froms" | grep -q 'gcr.io/distroless/static' || die "final stage must be distroless static"
grep -q 'CGO_ENABLED=0' "$DF" || die "build must be CGO_ENABLED=0"
grep -qE '^USER 10003(:10003)?$' "$DF" || die "image must run as uid 10003"
grep -qF 'ENTRYPOINT ["/amastan-tls-bump"]' "$DF" || die "binary must be /amastan-tls-bump"
grep -qF '"/amastan-tls-bump", "-healthcheck"' "$DF" || die "HEALTHCHECK must use the -healthcheck mode"

printf 'test_build_images_tls_bump: OK\n'
