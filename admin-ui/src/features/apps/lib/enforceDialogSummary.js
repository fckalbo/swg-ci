/**
 * Summarize enforce impact for A8 dialog from entitlements + compile-status.
 * @param {{ grants?: { items?: { effect?: string, enabled?: boolean }[] } } | null | undefined} entitlements
 * @param {object | null | undefined} compileStatus
 */
export function enforceDialogSummary(entitlements, compileStatus) {
  const items = entitlements?.grants?.items || []
  const blockRules = items.filter((g) => {
    if (g.enabled === false) return false
    return String(g.effect || '').toLowerCase() === 'block'
  }).length
  const grantRules = items.filter((g) => g.enabled !== false).length
  const gateways = compileStatus?.would_casb_apps
  let casbRules = grantRules
  if (gateways && typeof gateways === 'object') casbRules = Object.keys(gateways).length
  return { blockRules, grantRules, casbRules }
}
