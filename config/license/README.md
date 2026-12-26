# License keys (community seal)

| File | Purpose | Ship in community image? |
|------|---------|---------------------------|
| `keyring/amastan-2026-2.pub` | The founder's licence signing key (`kid=amastan-2026-2`) | **Yes**: the only file in a Community image's keyring |
| `keyring/amastan-2026-1.pub` | Earlier customer key (`kid=amastan-2026-1`) | **No**; Lite images still carry it (FINDING LITE-OLD-KID) |
| `vendor_ed25519.pub` | Legacy lab verify key | **No** on sealed customer images |
| `vendor_ed25519.pem` | Mint / sign tokens (vendor only; leaked in git history) | **Never** |

A Community image's stage keeps only `amastan-2026-2.pub` in the keyring (`scripts/productization/image/lib-licence-keyring.sh`; a release build fails without it), and its sidecar's default key path and the mount over `vendor_ed25519.pub` name the same file (`compose/packs/community-pack.yml`). The vendor tool (`tools/vendor-licensing/amastan_license.py`) mints under `amastan-2026-2` unless `--kid` says otherwise.

Sealed / customer images set `SWG_LICENSE_KEYRING_DIR=/config/license/keyring` and verify tokens only against `{kid}.pub` files in that directory. There is **no** fallback to `vendor_ed25519.pub` when `SWG_SEALED_IMAGE=1`.

Private mint keys are gitignored (`config/license/*.pem`). Strip any lab private material before export — see [docs/ops/community-appliance-seal.md](../../docs/ops/community-appliance-seal.md).

Community appliances activate a factory or customer-signed token with `max_users=25` via Admin UI or `SWG_LICENSE_KEY` (no private key on disk).
