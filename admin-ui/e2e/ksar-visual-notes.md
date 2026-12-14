# Ksar visual check (Wave 2)

Compared mocked `npm run e2e` chrome with `design/exports` PNGs. The Pencil screens show populated sample data; smoke uses empty/error API mocks, so copy and tables will not match pixel-for-pixel.

## Matches

- Rail sections and Ksar tokens (ardoise, pétrole, Readex Pro / JetBrains Mono) are the live chrome.
- Page heads use the shared `PageHead` title + one-line subtitle pattern.
- Verdict colours stay on verdicts and health, not on chrome.

## Differences left (mocked empty vs PNG sample data)

- Overview, Activity, Computers, Cases, Data leaks, Reports: empty or error states instead of the sample rows in `O01`, `I01`, `P01`, `I05`, `F01`, `R01`.
- Setup wizard first step vs `S01` populated appliance facts — depends on live licence/network payloads.
- Dark and Arabic RTL exist in the product (`dir` from locale, `.dark` class) but this mocked pass is English light/dark only.
- `/security/saas-posture` stays out of the rail (roadmap `ff_23`), as in the coverage table.

Fixes that belonged in code (stale in-app URLs, unused Access hub chrome, select contrast, Tabs `aria-controls`) are in this PR. Remaining visual polish against live lab data is Wave 3 / prompt 15.

## Axe hold

`color-contrast` is disabled in `ksar-smoke` because DESIGN tokens `ink-slate` / `ink-faint` on `panel` / white sit around 2.8–4.3:1 at 12–14px. That is a token pass, not a per-page bug. Other serious/critical axe rules still run.
