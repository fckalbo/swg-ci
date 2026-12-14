# Pomerium (M2 PR8 — private apps / ff_5)

Clientless HTTP ZTNA via Keycloak OIDC. **No Windows agent change. No Headscale.**

| Item | Lab value |
|------|-----------|
| Listen | `${SWG_DATA_IP}:8445` → container `:443` (lab self-signed `config/pomerium/tls`) |
| Demo upstream | `ztna-demo-app` (whoami), compose-internal only |
| OIDC | Keycloak realm `ai-swg`, client `pomerium` |
| Flag | `FF_ZTNA_ENABLED` (default false → Admin honesty `not_configured`) |

Must-nots: never publish on `0.0.0.0`; never Headscale; never mutate agent proxy/PAC; `/ready` independent of Pomerium.
