---
version: 1
slug: "admin-ui-src-features-policies-index-jsx"
primary_target: "admin-ui/src/features/policies/index.jsx"
related_targets: ["admin-ui/src/features/wildcards/index.jsx","admin-ui/src/features/classifier/TestUrl.jsx","admin-ui/src/features/categories/index.jsx","admin-ui/src/features/policies/PolicyPacksPage.jsx"]
---

# Surface brief: Protect web (web access policy)

Scope: Admin UI "Protect web" domain — Allow & block lists, overrides, access requests (user appeals + learner suggestions), website categories, sector packs, test a URL. Mode: Operate. Primary user: non-expert IT admin; SOC analyst second. Design deliverable: `design/protect-web-redesign.pen` (Pencil), not yet implemented.

Unresolved: readable rules stay preview-only (FF_OPA); category blocking is licensed; tenant scope is "global" today.

## Direction contract

THESIS: Every verdict is a passage through gates the admin can see and explain. Refuses the category default of tabbed raw lists with a cyan accent and jargon (Redis, Wasm, Mongo).

OWN-WORLD: Ksar. Dark rammed-earth umber rail, lime-plaster warm-gray ground, white panels with 1px seams, kasbah-door indigo for primary/focus only. Verdicts: tile green allow, madder block, saffron open-safely. Readex Pro (Latin + Arabic), tabular figures, mono only for hostnames.

STORY: The admin sees what is protected, answers who is waiting, fixes one site in under a minute, and can always see why a site got its verdict.

FIRST VIEWPORT: Rail left; header with tenant + search a site. Page "Protect web": a test-a-site bar at top, then "Waiting for you" (access requests count) and a rules table (Always allow / Always block / Forced verdict) as one unified list with filter chips. Primary action "Add a rule" top-right.

FORM: ksar gate passage, position 5 of the ordered list; seed:6efd2efcf58dcfb8.

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
