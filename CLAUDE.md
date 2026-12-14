# AI-SWG / Amastan — Claude Code

Canonical agent notes: @AGENTS.md

## Runtime truth (do not invent)

- Edit/run on the **lab appliance** (`/home/swg/swg-project`), not this laptop clone as runtime.
- Management vs data planes are **roles** (`SWG_MGMT_IP` / `SWG_DATA_IP`). Never collapse them. Never bind LAN roles on `0.0.0.0`.
- Windows enroll: data HTTP `:8010`. Live control plane: data HTTPS `:8443`. Never flip `:8010` to TLS. PAC is not live.
- After code changes on appliance: `./scripts/appliance/deploy-lab-appliance-ha.sh` then `./scripts/appliance/run-lab-qa-manifest.sh`.
- Commit only when asked.

## Skills (invoke with `/name`)

Project skills live in `.claude/skills/` (real copies for Claude Desktop). Desktop also has plugin `~/Claude/amastan-swg.plugin`. Prefer the matching skill before improvising:

| Topic | Skill |
| --- | --- |
| Deploy / QA / tunnels | `/lab-appliance` |
| Mgmt vs data / binds | `/appliance-canonical-ip` |
| DLP facade Phase A | `/dlp-facade-phase-a` |
| Sidecar API | `/sidecar-api` |
| Security audit | `/swg-security-review` |
| Windows enroll E2E | `/windows-enroll-e2e` |
| Direct proxy `.79:80` | `/windows-agent-direct-proxy` |
| WIN11 tshoot | `/windows-agent-troubleshoot` |

Full index is in `AGENTS.md` → Skills.

## Always-on locks

Loaded from `.claude/rules/`: appliance-only, Windows frozen baseline, Amastan features / One Story. Path-scoped rules cover Admin UI, sidecar, Wasm, appliance scripts.

## Product honesty

Public catalog: https://amastansolution.com/features (repo: `website/features.html` + `website/i18n/strings.json`). One Story = one investigation case (person + PC + website + file + email) on the appliance — not laptop AV/EDR replacement.
