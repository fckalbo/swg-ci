# Compose layout

## Blessed lab appliance stack (Phase 9 — 1500–2000 users)

**One profile:** `appliance`

**Files (merge in order):**

| File | Purpose |
|------|---------|
| `docker-compose.yml` | Base service definitions |
| `docker-compose.no-gpu.local.yml` | CPU-only Triton on lab VM |
| `docker-compose.lab-appliance.yml` | RAM caps, 3 Gunicorn workers, lab flags |
| `docker-compose.appliance-data.yml` | Redis Sentinel + sidecar `REDIS_SENTINEL_*` |

**Deploy:**

```bash
./scripts/appliance/deploy-lab-appliance-ha.sh
```

Equivalent:

```bash
docker compose -p swg-project \
  -f docker-compose.yml \
  -f docker-compose.no-gpu.local.yml \
  -f docker-compose.lab-appliance.yml \
  -f docker-compose.appliance-data.yml \
  --profile appliance up -d
```

### What `appliance` includes

- HAProxy → Envoy-A/B → Wasm → sidecar-a/b/c/d
- Redis **Sentinel only** (no legacy `redis` container)
- Standalone **MongoDB** (not mongo replica set)
- Triton, Milvus, Keycloak, Kasm, observability HA, mail sidecar

### What it excludes

- `single` profile (`envoy` + `sidecar` dev stack)
- Legacy `ha` / `ha-sp` / `ha-redundant` triple-profile deploy
- Bundled OpenLDAP (use lab AD via Admin GUI)
- Eval / test lane / duplicate stacks

## Laptop dev

```bash
docker compose --profile single up -d
```

## Archive

Older overlays (`eval`, `vmware-*`, full `ha-data` with mongo-rs) belong in git history or `compose/archive/` on full clones — not used by the KVM appliance.
