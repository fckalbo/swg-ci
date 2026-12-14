#!/usr/bin/env bash
# W1-F: amastan/envoy (Dockerfile.envoy) is the pinned Envoy plus pinned nftables and nothing else, and the
# image pipeline builds it, ships its Dockerfile and keeps verifying the pinned Envoy digest it is built FROM
# (the Community render now names amastan/envoy:<sha>, which verify-image-digests skips as a local build).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
DF="$REPO_ROOT/Dockerfile.envoy"
BF="$REPO_ROOT/scripts/release/build-images.sh"
PINNED='envoyproxy/envoy:v1.30-latest@sha256:b5cc70f5fe5503858817e897ae1da5d873dc32cbc493790b4e330b8a42c4af9d'

die() { printf 'test_build_images_envoy: %s\n' "$*" >&2; exit 1; }

[[ -f $DF ]] || die "Dockerfile.envoy missing"
froms=$(grep -E '^FROM ' "$DF" || true)
[[ $froms == "FROM $PINNED" ]] || die "Dockerfile.envoy must be exactly one FROM $PINNED (got: ${froms:-none})"
instr=$(grep -E '^[A-Z]+ ' "$DF" | awk '{print $1}' | tr '\n' ' ')
# W2-N: plus the sources label the deploy compares; after the RUN, so a new label value never re-runs the install.
[[ $instr == "FROM RUN ARG LABEL " ]] || die "Dockerfile.envoy may hold FROM, one RUN, then the sources ARG and LABEL only (got: $instr)"
[[ $(grep -E '^ARG ' "$DF") == 'ARG ENVOY_SOURCES_SHA=unlabeled' ]] || die "the only ARG is ENVOY_SOURCES_SHA=unlabeled"
[[ $(grep -E '^LABEL ' "$DF") == 'LABEL amastan.envoy.sources_sha256=$ENVOY_SOURCES_SHA' ]] || die "the only LABEL is amastan.envoy.sources_sha256"
run=$(sed -n '/^RUN /,/[^\\]$/p' "$DF" | tr -d '\\\n')
[[ $run =~ apt-get\ install\ -y\ --no-install-recommends\ nftables=([0-9][^ ]*)\ libnftables1=([0-9][^ ]*)\ +\|\| ]] ||
  die "the RUN must install exactly nftables=<version> libnftables1=<version>, no recommends: $run"
[[ ${BASH_REMATCH[1]} == "${BASH_REMATCH[2]}" ]] || die "nftables and libnftables1 versions differ"
[[ $run == *'rm -rf /var/lib/apt/lists/*'* ]] || die "the RUN must drop the apt lists"
# Fix round 1: a vanished pin fails with a message that names it and says what to do.
[[ $run == *"ERROR: the Ubuntu archive no longer carries the pinned nftables=${BASH_REMATCH[1]}"* && $run == *'Update both pins'* ]] ||
  die "the install must fail with the pin message (pinned version gone from the archive, update both pins)"
pkgs=$(grep -oE 'install -y[^|&]*' <<<"$run" | tr ' ' '\n' | grep -E '^[a-z0-9.+-]+=' | wc -l)
[[ $pkgs -eq 2 ]] || die "exactly two pinned packages expected, got $pkgs"

grep -qE '^if want envoy; then$' "$BF" || die "build-images.sh does not gate envoy on want"
grep -qE '^[[:space:]]+build_one envoy \. Dockerfile\.envoy$' "$BF" ||
  die "build-images.sh must run: build_one envoy . Dockerfile.envoy"
grep -q 'amastan/envoy:<sha>' "$BF" || die "usage text does not list amastan/envoy:<sha>"
grep -qx 'Dockerfile.envoy' "$REPO_ROOT/packaging/image/amastan-source-paths.txt" ||
  die "packaging/image/amastan-source-paths.txt must ship Dockerfile.envoy (compose builds from it)"
grep -qF "$PINNED" "$REPO_ROOT/docker-compose.yml" && die "docker-compose.yml still runs the upstream Envoy image"

# verify-image-digests still checks the pinned Envoy digest: it reads Dockerfile.envoy's FROM. A fake docker
# answers buildx (records each ref) and hands everything else (compose config) to the real one.
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  real=$(command -v docker)
  cat >"$tmp/docker" <<EOF
#!/usr/bin/env bash
if [[ \$1 == buildx && \$2 == version ]]; then exit 0; fi
if [[ \$1 == buildx && \$2 == imagetools ]]; then printf '%s\n' "\$4" >>"$tmp/refs"; exit 0; fi
exec "$real" "\$@"
EOF
  chmod +x "$tmp/docker"
  PATH="$tmp:$PATH" bash "$REPO_ROOT/scripts/release/verify-image-digests.sh" --no-catalog >"$tmp/out" 2>&1 ||
    die "verify-image-digests failed: $(tail -5 "$tmp/out")"
  grep -qxF "$PINNED" "$tmp/refs" || die "verify-image-digests does not verify $PINNED (Dockerfile.envoy FROM)"
else
  die "docker compose is required to check that verify-image-digests verifies the pinned Envoy (not verified)"
fi

printf 'test_build_images_envoy: OK\n'
