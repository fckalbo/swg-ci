# Repo root archive

Stray files that landed at `~/swg-project/` during dev/rsync — **not** part of the blessed layout.

| Folder | Contents |
|--------|----------|
| `dev-scripts/` | One-off root shell scripts (`debug_heavy.sh`, `test_*.sh`, …) |
| `stale-config/` | Duplicate `envoy-*.yaml` (canonical: `config/envoy-*.yaml`) |
| `stray-source/` | Accidental copies of sidecar/wasm source at repo root |
| `tmp-*` | Temporary build scratch dirs |

Run `./scripts/appliance/cleanup-repo-root.sh` to re-tidy after messy rsync.
