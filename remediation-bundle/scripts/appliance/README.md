# Lab appliance scripts

## Keycloak admin UI (FA-004)

On the lab HA stack, Keycloak is published on **127.0.0.1:8090** only (see `docker-compose.lab-appliance.yml`).
Runtime `.env` may still reference `${SWG_LAB_IP}:8090` for hostname URLs inside the LAN; do not widen the Docker port bind in `.env`.

From a laptop, use an SSH tunnel:

```bash
ssh -L 8090:127.0.0.1:8090 swg@192.168.122.79
```

Then open `http://localhost:8090` locally.

## Automated backups (FA-051)

```bash
./scripts/appliance/install-backup-cron.sh   # default 02:00 daily → ~/automated-backup.log
./scripts/appliance/run-automated-backup.sh  # manual run
```

Offsite copies default to `/home/swg/backups-offsite/<UTC-timestamp>/`.
