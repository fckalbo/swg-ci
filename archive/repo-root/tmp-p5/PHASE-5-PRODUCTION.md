# Phase 5 — Production readiness + upload @200 tuning

**Date:** 2026-06-28  
**Gate run:** `benchmark-results/phase-5-gate-20260628-192653/`

## Changes applied

| Component | Change |
|-----------|--------|
| `docker-compose.lab-appliance.yml` | **8 GiB** sidecar mem + **8 gunicorn workers** (lab overlay) |
| `config/envoy-a.yaml`, `envoy-b.yaml` | Sidecar CB **256 pending / 1024 requests** |
| `scripts/appliance/deploy-lab-appliance-ha.sh` | **`ha-redundant`** Redis Sentinel; post-up **`lab-appliance-ensure-proxy.sh`** |
| `scripts/appliance/repair-envoy-proxy.sh` | HA stack repair (haproxy + envoy-a/b), not eval profile |
| `scripts/appliance/verify-appliance-health.sh` | HA container detection (`swg-project-envoy-a-1`) |
| `scripts/appliance/lab-appliance-ensure-proxy.sh` | Boot/post-deploy sidecar + proxy smoke + repair |
| `scripts/load-test/lab-prod-readiness-checklist.sh` | Production auth, JWT, pinning, mem, Sentinel |
| `scripts/load-test/lab-soak-failover.sh` | 90s soak @50 workers + sidecar-a restart probe |
| `scripts/load-test/lab-classify-phase-gate.sh` | Phase ≥5 runs checklist + soak/failover |

## Boot / reboot proxy fix

After VM reboot, run (or install `@reboot` cron on appliance):

```bash
cd ~/swg-project && ./scripts/appliance/lab-appliance-ensure-proxy.sh
```

This starts Redis Sentinel if needed, repairs `:80` empty-reply, and runs health checks.

## Load test results (mixed 45s)

| Workers | Download | Stream | **Upload** |
|--------:|---------:|-------:|-----------:|
| 50 | 99.7% | 99.7% | **100%** (58/58) |
| 100 | 99.2% | 100% | **92.3%** (24/26) |
| 200 | 100% | 99.8% | **92.6%** (50/54) |

Upload @200 improved **87% → 92.6%** with 8 GiB sidecar + 8 workers + higher Envoy CB limits. Target ≥95% @200 not quite met; sidecar-a peaked ~689% CPU during gate.

## Target checklist

- [x] Sidecar mem ≥ 6 GiB applied (8 GiB)
- [x] Redis Sentinel in deploy profile
- [x] Proxy survives sidecar-a restart
- [x] Production auth checklist (9/9)
- [ ] Upload ≥95% @ 200 workers (actual **92.6%**)

## Verify

```bash
PHASE=5 USER_LEVELS="50 100 200" ./scripts/load-test/lab-classify-phase-gate.sh
./scripts/load-test/lab-prod-readiness-checklist.sh
```
