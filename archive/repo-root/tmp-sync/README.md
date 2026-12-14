# Compose archive

Legacy Docker Compose overlays — **not used** by the KVM lab appliance (`profile appliance`).

## Active stack (repo root)

| File | Role |
|------|------|
| `docker-compose.yml` | Base services + profiles |
| `docker-compose.no-gpu.local.yml` | CPU Triton on lab VM |
| `docker-compose.lab-appliance.yml` | RAM / worker tuning |
| `docker-compose.appliance-data.yml` | Redis Sentinel |

Deploy: `./scripts/appliance/deploy-lab-appliance-ha.sh`

## This folder

| File | Former use |
|------|------------|
| `docker-compose.ha.yml` | Legacy HA shim (use `profile appliance`) |
| `docker-compose.ha-data.yml` | Mongo RS + Sentinel triple-profile |
| `docker-compose.eval.yml` | Eval single-node stack |
| `docker-compose.vmware-*.yml` | VMware Workstation staging |
| `docker-compose.pilot.yml` / `prod.yml` | Alternate deploy targets |
| `docker-compose.*.override.yml` | One-off profiling / gunicorn experiments |
