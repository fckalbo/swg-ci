# Seccomp trace status

W3-R2 cloud worker could not trace a live Neko session (no Docker on the worker).
This profile is a fail-closed allowlist intended to be tighter than Docker's default.
Re-trace on the proof VM (`strace -f -c` / Docker `--security-opt`) and replace if needed.

For gVisor `runsc` sessions see `RUNSC.md` (Docker seccomp JSON is not attached under
runsc; gVisor is the syscall boundary).

## Host path + Docker API content (W3-R2 / pf18)

The profile file on the **host** defaults to:

`/opt/amastan/third_party/goblin/deploy/appliance/seccomp/neko-session.json`

`compose/modules/goblin.yml` binds that host file into `goblin-runner` at the same path so
`is_file()` agrees. Session start reads the file, validates JSON, and passes
`security_opt: seccomp=<json content>` to the Docker Engine API (the Python SDK does not
rewrite paths the way the docker CLI does; a path string yields
`Decoding seccomp profile failed: invalid character '/'`). Appliance mode refuses if the
file is missing or not valid JSON (never `seccomp=unconfined`).
