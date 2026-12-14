# Amastan AI-SWG — Admin Guide (Pilot RC1)

**Audience:** Deployment engineers and security administrators  
**Related:** User/Client Guide · System Specifications  
**Updated:** 2026-11-02

## Scope
Install appliance, HA stack, identity, policies, verification, capacity planning, roadmap.

## Capacity planning (named users)

| Named users | Peak concurrent (est.) | Nodes | vCPU | RAM | Disk |
|-------------|------------------------|-------|------|-----|------|
| Lab (<100) | <30 | 1 | 8+ | 32 GB | 200+ GB |
| 500 | ~50–100 | 1 (HA optional) | 12–16 | 48–64 GB | 500 GB |

Guidance assumes TLS inspect and typical office mix; heavy RBI needs more headroom. Validate in pilot load tests. Company 1000+ is sized with Amastan — multi-node figures for 2,000–20,000 users are not published until load-tested.

## Coming next
Filter bypass hardening · Azure AD/SAML/OIDC · safer ChatGPT/Copilot · finer CASB controls · ZTNA · multi-site fleet · stronger malware blocking · SOAR-style follow-up · richer SIEM/audit packs · sector packs.

See the HTML guide for full admin procedures.
