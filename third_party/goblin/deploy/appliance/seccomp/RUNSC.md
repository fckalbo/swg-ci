# Seccomp / AppArmor stance under gVisor `runsc` (W4-RB)

## Default (`GOBLIN_SESSION_RUNTIME=runc`)

Unchanged from W3-R2 F-019: Docker Engine applies the host Neko seccomp profile
(`neko-session.json`) as `security_opt: seccomp=<json>`. Appliance mode refuses
session start if the profile file is missing or invalid JSON. `no-new-privileges`
stays on. Host AppArmor (if present) is whatever Docker applies to the default
runtime; Goblin does not disable it for runc sessions.

## Optional (`GOBLIN_SESSION_RUNTIME=runsc`)

When sessions run under gVisor:

- **Syscall boundary** is gVisor's Sentry, not the host kernel via Docker's
  libseccomp profile. Goblin therefore **does not attach** the Neko Docker
  seccomp JSON under runsc (dockerd+runsc do not apply that profile the same
  way; attaching it is misleading).
- **AppArmor:** Goblin does not set an AppArmor profile for runsc sessions.
  gVisor does not use host AppArmor as the sandbox boundary.
- **`no-new-privileges:true`** remains in `security_opt`.
- **Fail closed:** if `GOBLIN_SESSION_RUNTIME=runsc` but `runsc` is missing from
  the host or not registered in Docker's `runtimes`, session start is **refused**.
  There is no silent downgrade to runc.

Default stays `runc` until the CTO proof shows sessions work under runsc on both
Lite and Community editions.
