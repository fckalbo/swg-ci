# License keys (community seal)

| File | Purpose | Ship in community image? |
|------|---------|---------------------------|
| `keyring/amastan-2026-1.pub` | Customer signing key (`kid=amastan-2026-1`) | **Yes** (sealed images) |
| `vendor_ed25519.pub` | Legacy lab verify key | **No** on sealed customer images |
| `vendor_ed25519.pem` | Mint / sign tokens (vendor only; leaked in git history) | **Never** |

Sealed / customer images set `SWG_LICENSE_KEYRING_DIR=/config/license/keyring` and verify tokens only against `{kid}.pub` files in that directory. There is **no** fallback to `vendor_ed25519.pub` when `SWG_SEALED_IMAGE=1`.

Private mint keys are gitignored (`config/license/*.pem`). Strip any lab private material before export — see [docs/ops/community-appliance-seal.md](../../docs/ops/community-appliance-seal.md).

Community appliances activate a factory or customer-signed token with `max_users=25` via Admin UI or `SWG_LICENSE_KEY` (no private key on disk).
