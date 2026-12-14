/**
 * Map `POST …/import-pack?dry_run=true` body to UI fields.
 * Sidecar shape: `{ preview: { rules_planned, delta: { add_count, … }, allowlist_conflicts, requires_confirm_removes, honesty } }`
 * @param {Record<string, unknown> | null | undefined} body
 */
export function mapPackDryRunResponse(body) {
  const preview = body?.preview
  const p = preview && typeof preview === 'object' ? preview : {}
  const delta = p.delta && typeof p.delta === 'object' ? p.delta : {}
  return {
    rulesPlanned: Number(p.rules_planned) || 0,
    addCount: Number(delta.add_count) || 0,
    updateCount: Number(delta.update_count) || 0,
    unchangedCount: Number(delta.unchanged_count) || 0,
    removesCount: Number(delta.removes_existing_rule_count) || 0,
    allowlistConflicts: Array.isArray(p.allowlist_conflicts) ? p.allowlist_conflicts : [],
    requiresConfirmRemoves: Boolean(p.requires_confirm_removes),
    honesty: typeof p.honesty === 'string' ? p.honesty : '',
  }
}

/** @param {unknown[]} items @param {boolean | undefined} configured */
export function packCatalogStatus(items, configured) {
  const applied = (items ?? []).filter(
    (row) => row && typeof row === 'object' && row.pack_id && row.imported_at,
  ).length
  const off = configured === false
  return { appliedCount: applied, featureOff: off }
}
