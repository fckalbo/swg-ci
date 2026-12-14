import { describe, expect, it } from 'vitest'
import { mapPackDryRunResponse, packCatalogStatus } from './packDryRun.js'

describe('mapPackDryRunResponse', () => {
  it('maps the sidecar dry-run preview shape', () => {
    const body = {
      ok: true,
      dry_run: true,
      preview: {
        rules_planned: 42,
        delta: {
          add_count: 10,
          update_count: 2,
          unchanged_count: 30,
          removes_existing_rule_count: 3,
        },
        allowlist_conflicts: [{ host: 'vendor.co', rule_id: 'r1', action: 'block', reason: 'host_on_allowlist' }],
        requires_confirm_removes: true,
        honesty: 'Pack import is a delta, not a CASB.',
      },
    }
    expect(mapPackDryRunResponse(body)).toEqual({
      rulesPlanned: 42,
      addCount: 10,
      updateCount: 2,
      unchangedCount: 30,
      removesCount: 3,
      allowlistConflicts: [{ host: 'vendor.co', rule_id: 'r1', action: 'block', reason: 'host_on_allowlist' }],
      requiresConfirmRemoves: true,
      honesty: 'Pack import is a delta, not a CASB.',
    })
  })
})

describe('packCatalogStatus', () => {
  it('counts applied imports from items with pack_id and imported_at', () => {
    const items = [
      { pack_id: 'edu', imported_at: '2026-01-01T00:00:00Z' },
      { pack_id: 'bank', imported_at: null },
      { name: 'orphan' },
    ]
    expect(packCatalogStatus(items, true)).toEqual({ appliedCount: 1, featureOff: false })
    expect(packCatalogStatus(items, false)).toEqual({ appliedCount: 1, featureOff: true })
  })
})
