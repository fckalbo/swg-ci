# Lab appliance scripts

## Keycloak admin UI (FA-004)

On the lab HA stack, Keycloak is on the **management** role (`SWG_MGMT_IP:8090`, lab `.78`).
SSH is management only (`swg@$SWG_MGMT_IP`). Data `:22` is closed.
Do not bind LAN roles on `0.0.0.0`. Grafana is Admin UI `/grafana/` (not leftover `:3001`).

```bash
ssh swg@"${SWG_MGMT_IP:-192.168.122.78}"
# Keycloak: http://$SWG_MGMT_IP:8090
```

## Automated backups (FA-051)

```bash
./scripts/appliance/install-backup-cron.sh   # default 02:00 daily → ~/automated-backup.log
./scripts/appliance/run-automated-backup.sh  # manual run
```

Offsite copies default to `/home/swg/backups-offsite/<UTC-timestamp>/`.
