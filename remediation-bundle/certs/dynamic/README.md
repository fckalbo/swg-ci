# Dynamic TLS material

Private keys (`*.key`) under `certs/` are generated on the appliance during deploy
(`scripts/appliance/ensure-appliance-tls-certs.sh`) and are **not** committed to git.

Only certificates and public material needed for local dev may be tracked; rotate keys per environment.
