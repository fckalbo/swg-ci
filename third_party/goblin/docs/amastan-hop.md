# Amastan → Goblin hop (sidecar)

Integration doc for sidecar → farm control today. Section labels: **current** = follow on the lab; **superseded 2026-11-15** = historical wording only (quotes in [decisions.md](decisions.md)).

## Env (sidecar on lab appliance) — **current**

```
RBI_ENGINE=goblin
GOBLIN_HOP_URL=http://192.168.122.80:8088
GOBLIN_HOP_TOKEN=<same as goblin-01 ~/goblin/.env>
KASM_RBI_MAX_SESSIONS=10
```

`GOBLIN_HOP_URL` must not use `0.0.0.0`, `.78`, or `.79` as the Goblin **bind** address (farm control listens on `.80`).

**Superseded 2026-11-15:** old `docs/do-not.md` line “Wire Goblin as Amastan `verdict=rbi` / block-page ‘Open safely.’” — product is now `RBI_ENGINE=goblin` on Community; see [decisions.md](decisions.md).

## Sidecar patch (in `swg-project`) — **current**

1. Copy [`bridge/goblin_hop.py`](../bridge/goblin_hop.py) → `sidecar/app/goblin_hop.py`.
2. In Kasm session helpers: if `goblin_hop.hop_enabled()`, call the hop client; else Kasm.
3. Destroy `gbl_*` ids via Goblin during mixed cutover.
4. Tor stays filtered on Amastan (W4-A08). Hop maps unknown/tor image ids → `firefox`.

Audit: Amastan `goblin.hop`; Goblin `source=amastan_hop`.

**Superseded 2026-11-15 (from `main:docs/amastan-hop.md`):** `Not a silent \`verdict=rbi\` rename unless you explicitly cut classify over.` — replaced by explicit `RBI_ENGINE=goblin` decision.

Kasm may stay on the lab appliance until hop and appliance mode are proven. Do not `docker compose rm kasm` until [kasm-cutover.md](kasm-cutover.md) preconditions pass.

## Prove (farm) — **current**

Admin create → pixels on `.80`. Inspect / block flows as product intends. Then progress Kasm stop on appliance.

Appliance **target** replaces `.80` LAN hop with internal control — [appliance-mode.md](appliance-mode.md).

## TLS / TURN (Safari, off-LAN) — **current**

Farm control HTTP `:8088` stays for the hop on the lab LAN.

- Operator UI + signaling: `https://192.168.122.80:8443` (`scripts/g0-enable-tls-turn.sh`)
- TURN: `turn:192.168.122.80:3478`
- Session users install **Goblin CA** from `http://192.168.122.80:8088/ca.crt` ([tls-trust.md](tls-trust.md))
- Keep `GOBLIN_HOP_URL=http://192.168.122.80:8088` for sidecar (no Goblin CA required on hop HTTP)

## Kasm stop — **current**

See [kasm-cutover.md](kasm-cutover.md). Volumes stay for rollback.