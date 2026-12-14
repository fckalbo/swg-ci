# Audit-rebuild live contracts

Fast post-deploy / QA gate from the 2026-08-07 full-system audit.

```bash
cd /home/swg/swg-project
AUDIT_LIVE=1 .venv/bin/pytest tests/audit-rebuild/ -q --no-cov
```

Also invoked from `scripts/appliance/deploy-lab-appliance-ha.sh` and `run-lab-qa-manifest.sh` (uses `.venv/bin/pytest`).
