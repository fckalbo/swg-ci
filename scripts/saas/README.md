# SaaS pull (appliance)

Copy of Amastan-SAAS `scripts/appliance-pull.py`. Customer-initiated license/CRL/artifact pull. Not a heartbeat. Not classify.

```bash
python3 scripts/saas/appliance-pull.py --base https://saas.example.com --pull-token 'alp_…' --out /var/lib/amastan/pull
```

Do not point `--base` at `192.168.122.79`.
