# Runtime per-service env files (mode 0600)

Created by `stack-prepare` (`prep_write_service_secrets`) before every compose call, and on
an appliance also whenever `amastan-priv` writes the stack `.env` (`stack-dotenv-install`
during Setup, before the compose files are validated; `stack-dotenv-merge-missing` at every
stack start): `appliance-cli/internal/stackenv/service_secrets.go`. The two writers have the
same mapping, modes and owners; a Go test fails when they differ.
Never commit `*.env` — see `.gitignore` (`secrets/*.env`). Keep this folder via `.gitkeep`.

| File | Keys | Listed by (`env_file`) | Host owner | Reader |
| --- | --- | --- | --- | --- |
| `cert-rotator.env` | `CERT_ROTATOR_API_TOKEN` | `cert-rotator` and the control sidecars `sidecar`, `sidecar-a`, `sidecar-b` — nothing else | uid 10004 (rotator `USER`) | Docker daemon (root) opens `env_file` on the host and injects into the container; no other host process should read it (so the owner does not matter to the sidecars). |
| `sidecar.env` | `AUDIT_CHAIN_SIGNING_KEY`, `AI_DRILL_KEY`, `JWT_PRIVATE_KEY_PATH`, `MONGODB_ROOT_PASSWORD` — not the rotator token | every sidecar (`sidecar`, `sidecar-a` … `sidecar-d`) | uid 10005 (sidecar family `USER`) | Same: Docker daemon is the only host reader. |
| `mongodb.env` | `MONGODB_ROOT_PASSWORD`, `MONGODB_ROOT_USER` | `mongodb` | root (the Mongo image entrypoint runs as root) | Same: Docker daemon is the only host reader. |
| `keycloak.env` | `KEYCLOAK_ADMIN_USER`, `KEYCLOAK_ADMIN_PASSWORD`, `KEYCLOAK_DB_PASSWORD`, and the names the image reads: `KC_DB_PASSWORD`, `KC_BOOTSTRAP_ADMIN_PASSWORD`, `KEYCLOAK_ADMIN`, `KC_BOOTSTRAP_ADMIN_USERNAME` | `keycloak`, `keycloak-init` (profile `sso`) | uid 1000 (the Keycloak image `USER`) | Same: Docker daemon is the only host reader. |
| `keycloak-db.env` | `KEYCLOAK_DB_PASSWORD`, and the name the image reads: `POSTGRES_PASSWORD` | `keycloak-db` (profile `sso`) | root (the PostgreSQL entrypoint starts as root, then drops to uid 999) | Same: Docker daemon is the only host reader. |

Derived lines (the two Keycloak files): `KC_DB_PASSWORD` and `POSTGRES_PASSWORD` are
`KEYCLOAK_DB_PASSWORD` under the name each image reads, `KC_BOOTSTRAP_ADMIN_PASSWORD` is
`KEYCLOAK_ADMIN_PASSWORD`, and the bootstrap admin name (`KEYCLOAK_ADMIN`,
`KC_BOOTSTRAP_ADMIN_USERNAME`) is `KEYCLOAK_ADMIN_USER` (default `admin`): the name the
control sidecars log in to Keycloak with, so the three always agree. A name the `.env` sets
itself is copied instead and wins. The files are written whether SSO is on or off (compose
needs them to exist).

The database user is not a setting: the compose files fix it (`POSTGRES_USER=keycloak`,
`KC_DB_USERNAME=keycloak`). There is no `KEYCLOAK_DB_USER` key; a line of that name in an
`.env` is ignored.

`keycloak-init` takes the admin name and password from its environment (this file); the
password is never an argument of `keycloak_configure_ai_swg.py`, which refuses
`--master-password`.

Values: compose reads these files with its own env-file rules (`$` is interpolated and ` #`
starts a comment in a bare value). A value is written bare only when it matches
`[A-Za-z0-9_./:@%+=,-]*` — everything Setup generates does — and single-quoted otherwise,
which compose keeps literally. A value with a single quote or a line break is refused; the
error names the key, never the value. `scripts/ops/ensure-cert-rotator-token.sh` (lab) writes
`cert-rotator.env` by the same rule.

A missing file is a hard compose error (entries are required, not optional): stack-prepare
writes them before its first step that runs `docker compose`.
CI / compose-lock tests create empty stubs in their own working copy (never real secrets):
`scripts/ci/ensure-compose-secret-stubs.sh` only creates a missing file. A test that needs
its own values renders from a temporary project directory
(`run_compose_config_in_temp_project` in `scripts/goblin/compose_config_test.py`). A file
that exists here is never written, overwritten or deleted by a test.
