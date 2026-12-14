# Scripts layout

Operational scripts are grouped by role. **ISE helpers were removed** (`ise_purge_inactive_endpoints.py`, `ise_recovery.py`).

## Active folders

| Folder | Purpose |
|--------|---------|
| [appliance/](./appliance/) | Deploy, health, teardown, upgrade — **start with** `deploy-lab-appliance-ha.sh` |
| [load-test/](./load-test/) | Phase 9 benchmarks, timed mixed load, profiling |
| [runtime/](./runtime/) | Cert rotation, Envoy/Triton/Mongo entrypoints, policy bootstrap |
| [identity/](./identity/) | JWT mint, Keycloak bootstrap, admin passwords |
| [pilot/](./pilot/) | Pilot connector CLI, Windows agent install/enroll |
| [ops/](./ops/) | Day-to-day runbook: appeals, verify, demos, compose teardown |
| [host/](./host/) | Lab VM host: Samba share, Docker CE install |
| [gates/](./gates/) | CI / engineering gates (no live stack required for some) |
| [ml/](./ml/) | Model download and edge retrain helpers |
| [lib/](./lib/) | Shared Python modules for render/audit tooling |
| [data/](./data/) | Domain lists and JSON fixtures used by loaders |

## Archive (historical)

| Folder | Purpose |
|--------|---------|
| [archive/eval-staging/](./archive/eval-staging/) | VMware/eval stack, golden image export |
| [archive/delivery-audit/](./archive/delivery-audit/) | HTML renders, visual crawl, persona audits |
| [archive/sprint-gates/](./archive/sprint-gates/) | Sprint 2–5 one-off acceptance gates |
| [archive/legacy-ha/](./archive/legacy-ha/) | `ha-redundant` profile helpers |

## Common commands

```bash
# Lab / commercial HA appliance (this wave — dual-home)
./scripts/appliance/deploy-lab-appliance-ha.sh
./scripts/appliance/run-lab-qa-manifest.sh

# Community sku-25 (not this HA lab; internal Admin API may be loopback :8000)
./scripts/ops/up-oss-stack.sh
./scripts/ops/verify-oss-stack.sh

./scripts/load-test/lab-load-test-timed.sh
python3 scripts/identity/generate_jwt.py --sub admin --roles admin --tenant_id global
./scripts/pilot/pilot-connect.sh status
```

## Docker paths

Compose and sidecar images reference categorized paths, e.g.:

- `scripts/runtime/patch-envoy-wasm-plugin-config.sh` → `/app/scripts/runtime/...` in sidecar
- `scripts/runtime/cert_rotation_daemon.py` → `/scripts/runtime/...` in cert-rotator
- `scripts/identity/keycloak_configure_ai_swg.py` → Keycloak init container
