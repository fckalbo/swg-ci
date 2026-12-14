/** @typedef {'allow' | 'block' | 'override' | 'sni'} RuleKind */

export const RULE_FILTER_IDS = /** @type {const} */ (['allow', 'block', 'forced', 'sni'])

/**
 * @param {{ kind: RuleKind, domain: string, verdict?: string, note?: string }} row
 * @param {Set<string>} activeFilters
 */
export function ruleMatchesFilter(row, activeFilters) {
  if (!activeFilters.size) return true
  const bucket =
    row.kind === 'allow'
      ? 'allow'
      : row.kind === 'block'
        ? 'block'
        : row.kind === 'sni'
          ? 'sni'
          : 'forced'
  return activeFilters.has(bucket)
}

/**
 * @param {string} q
 * @param {{ domain: string }} row
 */
export function ruleMatchesSearch(q, row) {
  const needle = (q || '').trim().toLowerCase()
  if (!needle) return true
  return row.domain.toLowerCase().includes(needle)
}
