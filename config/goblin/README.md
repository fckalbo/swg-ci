# Goblin hop credentials (sidecar RBI)

Place a hop bearer token at `hop-token` (mode `0600` or `0400`). Never commit the token.

Until the in-appliance Goblin fragment (slice H6) is merged, point `GOBLIN_HOP_URL` at an external lab hop listener (HTTPS, **no path**).