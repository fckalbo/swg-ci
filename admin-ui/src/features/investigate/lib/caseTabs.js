export const CASE_TAB_NEEDS = 'needs'
export const CASE_TAB_CLOSED = 'closed'
export const CASE_TAB_FALSE = 'false'

/** @param {string} status */
export function caseTabForStatus(status) {
  const s = String(status || '').toLowerCase()
  if (s === 'false_positive') return CASE_TAB_FALSE
  if (s === 'resolved') return CASE_TAB_CLOSED
  return CASE_TAB_NEEDS
}

/** @param {Record<string, unknown>[]} items @param {string} tab */
export function filterCasesByTab(items, tab) {
  return items.filter((c) => caseTabForStatus(c.status) === tab)
}

/** @param {Record<string, unknown>[]} items */
export function caseTabCounts(items) {
  return {
    [CASE_TAB_NEEDS]: filterCasesByTab(items, CASE_TAB_NEEDS).length,
    [CASE_TAB_CLOSED]: filterCasesByTab(items, CASE_TAB_CLOSED).length,
    [CASE_TAB_FALSE]: filterCasesByTab(items, CASE_TAB_FALSE).length,
  }
}
