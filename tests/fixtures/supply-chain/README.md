# Supply-chain test fixtures (W4-S)

**Stub only.** Never the release signing key.

- `cosign-stub.pub` — public half of a throwaway cosign keypair. The sign/verify
  test generates a *different* throwaway keypair for positive cases, then asserts
  verification against this fixture pub refuses that foreign signature.
- `release-images.fixture.json` — input for SBOM emit/parse tests.
- `wasm-*.bin` — byte-for-byte gate fixtures (not the product Wasm filter).

Production release signing uses a hardware token on an offline host.
CI never holds that key. See `docs/ops/supply-chain-signing.md`.
