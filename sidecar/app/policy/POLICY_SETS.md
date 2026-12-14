# Policy sets (future)

Today, policy is composed from whitelist/blocklist, wildcards, overrides, and edge snapshots — there is **no** first-class `policy_set` object in Mongo/Redis.

**Planned:** named policy sets per tenant (versioned bundles) applied atomically to edge snapshots. Until then, use tenant-scoped Redis keys documented in `policy/service.py`.


## Pilot scope decision (2026-07-10, FA-093)

**Status: accepted wontfix for pilot.** Policy sets remain composed from whitelist/blocklist, wildcards, overrides, and edge snapshots. A first-class `policy_set_id` is deferred to post-pilot.

**Product sign-off:** Lab/pilot operators manage policy via existing admin APIs and Redis tenant keys. Named versioned policy sets are not required for the 2026 pilot completion gate.

**Workaround:** Use tenant-scoped blocklist/whitelist + category blocks + overrides; edge snapshot `content_hash` provides change detection.


## Pilot scope decision (2026-07-10, FA-093)

**Status: accepted wontfix for pilot.** Policy sets remain composed from whitelist/blocklist, wildcards, overrides, and edge snapshots. A first-class `policy_set_id` is deferred to post-pilot.

**Product sign-off:** Lab/pilot operators manage policy via existing admin APIs and Redis tenant keys. Named versioned policy sets are not required for the 2026 pilot completion gate.

**Workaround:** Use tenant-scoped blocklist/whitelist + category blocks + overrides; edge snapshot `content_hash` provides change detection.
