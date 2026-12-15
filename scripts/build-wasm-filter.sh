#!/usr/bin/env bash
# Reproducible Wasm build (proxy-wasm links reliably on Rust 1.82).
# Default installs into config/my_wasm_filter.wasm.
# --output PATH writes only there (used by the F-064 byte-match gate; does not
# overwrite the committed binary unless PATH is that file).
set -euo pipefail

die() { printf 'build-wasm-filter: %s\n' "$*" >&2; exit 1; }

ROOT=""
OUTPUT=""
TOOLCHAIN="${RUST_TOOLCHAIN:-1.82.0}"

usage() {
  cat <<'EOF'
Usage: build-wasm-filter.sh [--repo-root DIR] [--output PATH]

Builds my-wasm-filter for wasm32-unknown-unknown with Rust TOOLCHAIN (default 1.82.0).
Without --output, copies the artifact to <repo>/config/my_wasm_filter.wasm.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo-root) shift; ROOT=${1:?}; shift ;;
    --output) shift; OUTPUT=${1:?}; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

if [[ -z $ROOT ]]; then
  ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fi
[[ -d $ROOT/my-wasm-filter ]] || die "my-wasm-filter/ missing under $ROOT"
command -v cargo >/dev/null 2>&1 || die "cargo not found on PATH"
if ! cargo "+${TOOLCHAIN}" --version >/dev/null 2>&1; then
  die "Rust toolchain ${TOOLCHAIN} not installed (rustup toolchain install ${TOOLCHAIN})"
fi

cd "${ROOT}/my-wasm-filter"
cp Cargo.toml Cargo.toml.buildbak
sed -i 's/edition = "2024"/edition = "2021"/' Cargo.toml
sed -i 's/crate-type = \["cdylib", "rlib"\]/crate-type = ["cdylib"]/' Cargo.toml
trap 'mv -f Cargo.toml.buildbak Cargo.toml' EXIT
# Reproducible across machines: panic/location strings from dependencies embed absolute source
# paths (e.g. ~/.cargo/registry/src/...). Remap the cargo home and the repo root to fixed
# prefixes so the binary carries no build-host path and every machine gets the same bytes.
# RUSTFLAGS is set (not appended): ambient flags would make the build host-dependent.
CARGO_HOME_DIR="${CARGO_HOME:-${HOME}/.cargo}"
export RUSTFLAGS="--remap-path-prefix=${CARGO_HOME_DIR}=/cargo --remap-path-prefix=${ROOT}=/src"
cargo "+${TOOLCHAIN}" build --release --target wasm32-unknown-unknown

built="${ROOT}/target/wasm32-unknown-unknown/release/my_wasm_filter.wasm"
[[ -f $built ]] || die "build produced no artifact at $built"

if [[ -z $OUTPUT ]]; then
  OUTPUT="${ROOT}/config/my_wasm_filter.wasm"
fi
mkdir -p "$(dirname "$OUTPUT")"
cp "$built" "$OUTPUT"
ls -la "$OUTPUT"
