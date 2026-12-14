#!/usr/bin/env bash
# F-185: registry_ref must keep host:port/repo pins, not rewrite them as docker.io/library/host.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="$REPO_ROOT/scripts/release/verify-image-digests.sh"
ME=test_registry_ref_port
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }

# Extract registry_ref from the script and exercise it in a subshell.
fn=$(sed -n '/^registry_ref() {$/,/^}$/p' "$SCRIPT")
[[ -n $fn ]] || die "registry_ref() not found in verify-image-digests.sh"

DIGEST=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
PORT_REF="registry.example.com:5000/amastan/sidecar@sha256:${DIGEST}"
OFFICIAL="mongo:8@sha256:${DIGEST}"
NAMESPACED="quay.io/keycloak/keycloak:25.0@sha256:${DIGEST}"

got=$(bash -c "set -euo pipefail; $fn; registry_ref '$PORT_REF'")
[[ $got == "$PORT_REF" ]] || die "port-qualified pin rewritten: got [$got]"

got=$(bash -c "set -euo pipefail; $fn; registry_ref '$OFFICIAL'")
[[ $got == "docker.io/library/$OFFICIAL" ]] || die "official image: got [$got]"

got=$(bash -c "set -euo pipefail; $fn; registry_ref '$NAMESPACED'")
[[ $got == "$NAMESPACED" ]] || die "namespaced image rewritten: got [$got]"

printf '%s: OK\n' "$ME"
