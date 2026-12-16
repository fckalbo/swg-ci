# Pomerium (M2 PR8 — private apps / ff_5)

Clientless HTTP ZTNA via Keycloak OIDC. **No Windows agent change. No Headscale.**

| Item | Lab value |
|------|-----------|
| Listen | `${SWG_DATA_IP}:8445` → container `:443` (lab self-signed `config/pomerium/tls`) |
| Demo upstream | `ztna-demo-app` (whoami), compose-internal only |
| OIDC | Keycloak realm `ai-swg`, client `pomerium` |
| Flag | `FF_ZTNA_ENABLED` (default false → Admin honesty `not_configured`) |
| Secrets | Per-box under `config/pomerium/secrets/` (0600) — never constants in git |

## Secrets (per appliance)

Mint once on Setup / first boot (idempotent):

```bash
./scripts/appliance/ensure-pomerium-secrets.sh
```

Files written (mode 0600):

- `config/pomerium/secrets/shared_secret`
- `config/pomerium/secrets/cookie_secret`
- `config/pomerium/secrets/oidc_client_secret`
- `config/pomerium/oidc-client-secret` (mirror for compose `POMERIUM_OIDC_CLIENT_SECRET_FILE`)

The sidecar renderer **refuses** to write Pomerium YAML if any of these are missing
(fail closed). The tracked `config.yaml` template holds placeholders only.

### Rotation

1. Stop Pomerium.
2. `./scripts/appliance/ensure-pomerium-secrets.sh --rotate`
3. Push the new OIDC secret into Keycloak (`scripts/identity/keycloak_configure_pomerium.py`
   with `--secret-file config/pomerium/oidc-client-secret`).
4. Re-render / recreate Pomerium so it loads the new shared/cookie secrets.
5. Existing sessions are invalidated (shared + cookie secrets changed).

Must-nots: never publish on `0.0.0.0`; never Headscale; never mutate agent proxy/PAC; `/ready` independent of Pomerium.
