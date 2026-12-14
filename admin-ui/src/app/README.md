# Admin UI app shell

Wave 0 owns this folder. Domain agents edit only their own files here.

## Who edits what

| Agent | Route module | Nav module | Locale namespace |
|---|---|---|---|
| Overview | `routes/overview.jsx` | `nav/overview.js` | `locales/<lang>/overview.json` |
| Protect web | `routes/protect.jsx` | `nav/protect.js` | `locales/<lang>/protect.json` |
| People | `routes/people.jsx` | `nav/people.js` | `locales/<lang>/people.json` |
| Computers | `routes/computers.jsx` | `nav/computers.js` | `locales/<lang>/people.json` (computers copy lives with People until a computers namespace is split) |
| App access | `routes/apps.jsx` | `nav/apps.js` | `locales/<lang>/apps.json` |
| Investigate | `routes/investigate.jsx` | `nav/investigate.js` | `locales/<lang>/investigate.json` |
| Data leaks | `routes/dataleaks.jsx` | `nav/dataleaks.js` | `locales/<lang>/dataleaks.json` |
| Reports | `routes/reports.jsx` | `nav/reports.js` | `locales/<lang>/reports.json` |
| System | `routes/system.jsx` | `nav/system.js` | `locales/<lang>/system.json` |
| Setup | `routes/setup.jsx` | none (not in the daily rail) | `locales/<lang>/setup.json` |
| Advanced | `routes/advanced.jsx` | `nav/advanced.js` | `locales/<lang>/advanced.json` |

`nav/index.js` only assembles the seven sections. Do not add items there.

Shared controls live in `src/components/ksar/`. If a domain needs a new one, note it on the PR under "Needs from foundation" instead of editing that folder.

`App.jsx` imports every route module. Add a route in your module; do not reorder someone else's.

## Rail

Seven sections. Only the open section expands. Advanced tools are a sub-list under System and stay hidden until the signed-in person turns on "Advanced tools" (`X01`). The bell opens `/alerts`.

Role and licence gates match the previous menu. New URLs render the existing pages and the old URLs redirect, so the console keeps working until each domain agent replaces its pages.
