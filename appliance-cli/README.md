# `amastan` CLI

Command dispatch uses Cobra 1.9.1. The existing `status` and `selftest` flag
parsers remain responsible for their flags and output so their CLI contracts
stay unchanged.

## UI foundation (`internal/ui`, slice D-3)

Shared terminal UI for the future setup wizard and console:

- **Theme** — truecolor palette from doc 24 mock-ups, with 16-colour (`TERM=linux`)
  and no-colour (`NO_COLOR`) modes via `lipgloss` (`InstallColorProfile` sets
  termenv TrueColor / ANSI / Ascii for tests and rendering).
- **Logo** — half-block brand mark generated from `website/assets/brand/logo-mark.png`
  (navy plate removed). Regenerate after asset changes:

  ```bash
  go run ./cmd/genlogo -o internal/ui/logo_data.go -src ../website/assets/brand/logo-mark.png
  ```

- **Widgets** — `DrawFrame`, `DrawStepList`, `DrawSetupFooter` on an 80×24 grid.
- **i18n** — embedded `internal/ui/i18n/{en,fr}.yaml`.

Golden chrome tests: `internal/ui/testdata/setup_shell_*.golden` (frame +
step list only). Setup step screens (slice D-6): `internal/setup/testdata/setup_*`.

```bash
UPDATE_GOLDEN=1 go test ./internal/ui/... ./internal/setup/...
```

## Setup wizard (`internal/setup`, slice D-7)

Steps 1–13 (Welcome through Traffic & policy). **UI + validators only** — no apply,
no `answers.yaml`, no `/etc/amastan` writes. Isolated mode requires two distinct
NICs. Directory and Alerts can be skipped. Passwords are never echoed.

`amastan setup --once --step 0..12` renders one screen for golden/CI; full TUI
needs a terminal.

`amastan setup --from answers.yaml` (slice D-8) loads a versioned answers file,
rejects secret and unknown fields, and prints whether the document is valid.
`--dry-run` (slice D-9) prints a Plan() diff (hostname/NTP → accounts → certificates
→ storage → network last). There is no Apply(). Passwords cannot appear in the schema.

Build stays static:
`CGO_ENABLED=0 go build ./cmd/amastan`.

## Console home (`internal/console`, slice D-4)

Read-only Amastan console home (doc 24 mock-up c1):

- `amastan console` on a TTY runs an interactive Bubble Tea UI with **10 s** status
  refresh via the existing `status.Collect` path (`amastan status` output unchanged).
- `amastan console --once` prints a single home frame (used in tests and scripts).
- Menu navigation (numbers / arrows / Enter). Item **1** opens a read-only status
  view; items **2–12** show **Not available yet** (no stub actions, no extra cobra verbs).
- **Not** wired to tty1/systemd in this slice.

Golden screens: `internal/console/testdata/console_home_*.golden`. Refresh:

```bash
UPDATE_GOLDEN=1 go test ./internal/console/...
```

## Console lock (`internal/sessionlock`, slice D-5)

Console actions stay behind a session guard (viewing status stays open while locked):

- Starts **locked**; **U** / **R** open password or recovery prompts (secrets never echoed on screen).
- **PAM** lives in `cmd/amastan-pamverify` (`go build -tags pam`, `CGO_ENABLED=1`); the static `amastan` binary delegates via `internal/pamauth`.
- **3** failed attempts → **5 minute** lockout; **5 minute** idle auto-lock; **L** locks immediately.
- Recovery codes verify against an on-disk **argon2id** hash (`/etc/amastan/recovery.codehash`, written by disk enrolment; override with `AMASTAN_RECOVERY_HASH`). The console password Setup sets is stored as an argon2id hash in `/etc/amastan/console-password.argon2` (0600).
- No privileged menu actions ship in this slice (unlock is wired; actions wait for later slices).

## Read-only status

`amastan status` prints a human-readable appliance summary. Add `--json` for
machine-readable output. A degraded appliance still produces a report and
returns exit code `0`; usage errors return `2`, and an output failure returns
`3`.

The JSON report has `schema_version: 1`, a generation timestamp, and the
following top-level fields:

| Field | Meaning |
|---|---|
| `layout`, `management_ip`, `data_ip`, `version` | A `value`, `status`, and `reason` record. Missing or invalid config is `unavailable`. The version is currently unavailable because the build does not embed one. |
| `services` | Docker container counts, or `unavailable` if the current user cannot query Docker. The command does not grant Docker access. |
| `last_selftest` | The report timestamp, age in seconds, and pass/warn/fail/skip counts. Reports older than 24 hours are `stale`; missing or invalid reports are `unavailable`. |
| `last_licence_observation` | The status from the `ST-09` check in that self-test report and the report timestamp. This is historical, not a current licence validation. |
| `resources` | CPU count, 1-minute load, memory, root filesystem usage, and uptime. Each resource is independently `ok` or `unavailable`. |

Every `value` record uses:

```json
{"value": null, "status": "unavailable", "reason": "runtime configuration was not found"}
```

Secrets and raw runtime environment contents are never included in the status
report. The command is read-only and does not change configuration or services.
