# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Two surfaces share this record; each gets its own surface brief later.

- **Admin UI (`admin-ui/`)** — IT first, SOC second. The day-to-day user is a non-expert IT admin at a 25–500+ seat organisation who configures and watches the web filter without being a security specialist. A security/SOC analyst steps in when a case surfaces (DLP flag, RBI session, One Story investigation case).
- **Marketing site (`website/`, https://amastansolution.com)** — the buyer evaluating a self-hosted web filter: enterprise IT, banking/financial services, government and critical networks, telecom/MSSP. They want to understand what it does, what is real today versus roadmap, and request a paid pilot or VM.

## Product Purpose

Amastan is a self-hosted AI secure web gateway. It checks staff browsing and then allows the site, blocks it, or opens it in a sealed remote browser (RBI), with a control panel operators can understand. Policies, verdicts and logs stay on the customer's own appliance, not in a vendor cloud.

Success: an IT admin can run it day to day without a specialist, a SOC analyst can explain any decision, and a buyer can verify claims against what the lab appliance actually does.

## Positioning

Web control that stays on your servers. Sovereignty and explainable decisions ("not a black box") for organisations that cannot accept opaque cloud inspection by default — combined with AI judgment for unknown URLs instead of a static category list only.

## Operating Context

- Runs as a dual-home HA appliance: management plane (Admin UI, SSH, Keycloak, Grafana `/grafana/`) and data plane (HAProxy, Goblin RBI, sidecar). The Admin UI is reached on the management plane.
- Staff identity via LDAP/AD; Windows endpoint agent keeps company PCs on the path.
- Buyers evaluate through a 60-day paid pilot or a lab VM, then packs: Community ≤25 · Business 50–100 · Company 300–500+.
- One Story: the SOC opens one investigation case (this person + this PC + this website + this file + this email) on the appliance.

## Capabilities and Constraints

- Available now (Pilot RC1+): allow/block/RBI; AI for unknown websites; checkpoint on every click; control panel; know who is browsing (directory/UPN attribution, not full SSO/MFA replacement); live health and charts; HA; alerts to the security team (not a SIEM replacement); DLP detect/flag [Licensed] (not prevent); unofficial cloud apps [Licensed] (not full SaaS-API CASB); email-link help; Windows agent; known-bad download scan (not laptop AV); trap-page warn (not block-by-default); One investigation case — scaffolding only; readiness/honesty doctor.
- Roadmap claims are bands (Soon / After / Later) in `website/i18n/strings.json` (`ff_*`). Never present roadmap items as shipped.
- Not laptop antivirus/EDR. Not a CRM on the customer box. DLP is detect-and-alert today.
- Admin UI stack: React 19, Vite, Tailwind/shadcn-style components, base-ui, Tremor charts, i18next, next-themes, Geist font. Site: static HTML/CSS/JS with `i18n/strings.json`.
- Canonical feature copy: `website/features.html` + `website/i18n/strings.json` (`fn_*` now, `ff_*` roadmap).

## Brand Commitments

- Name: **Amastan**. Footer line: "Amastan AI web filter · Self-hosted web security you control".
- Voice: plain, honest, operator-respecting. Every claim matches what the appliance does today; limits are stated ("not prevent", "scaffolding only", "not a SIEM replacement").
- Logo: `website/assets/brand/logo-mark.png`, `logo-outline.png`.

## Evidence on Hand

- Product screenshots: `website/assets/screens/` (dashboard, traffic, block page, policy, Grafana).
- Product film and demo: `website/assets/video/` (EN/FR captions).
- Guides: user, admin, system specifications (website Resources).
- No customer logos, testimonials, case studies, benchmarks or public pricing exist. Do not fabricate any.

## Product Principles

1. Honesty over reach: ship the claim only when the appliance proves it; label roadmap and licensed items.
2. Your servers, your evidence: data stays on the customer's infrastructure, and the UI makes that tangible.
3. Explainable decisions: every allow/block/RBI verdict can be explained to an operator or auditor.
4. Built for the non-expert operator first: plain labels, clear next actions; depth available for the SOC.
5. One story, not four screens: correlate person, PC, website, file and email into one case.

## Accessibility & Inclusion

- WCAG 2.2 AA on both surfaces.
- Arabic RTL is first-class: site ships en/fr/ar; Admin UI ships ar-SA among 8 locales (en-US, fr-FR, ar-SA, de-DE, es-ES, ja-JP, pt-BR, zh-Hans).
- Admin UI works in both light and dark themes.
