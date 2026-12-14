#!/usr/bin/env bash
# Reproducible Wasm build (proxy-wasm links reliably on Rust 1.82).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}/my-wasm-filter"
TOOLCHAIN="${RUST_TOOLCHAIN:-1.82.0}"
cp Cargo.toml Cargo.toml.buildbak
sed -i 's/edition = "2024"/edition = "2021"/' Cargo.toml
sed -i 's/crate-type = \["cdylib", "rlib"\]/crate-type = ["cdylib"]/' Cargo.toml
trap 'mv -f Cargo.toml.buildbak Cargo.toml' EXIT
cargo "+${TOOLCHAIN}" build --release --target wasm32-unknown-unknown
cp "${ROOT}/target/wasm32-unknown-unknown/release/my_wasm_filter.wasm" "${ROOT}/config/my_wasm_filter.wasm"
ls -la "${ROOT}/config/my_wasm_filter.wasm"
