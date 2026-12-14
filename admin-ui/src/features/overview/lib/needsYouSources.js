/**
 * @typedef {'ok' | 'error' | 'pending' | 'skipped'} SourceStatus
 */

/**
 * @param {{ isPending?: boolean, isError?: boolean, enabled?: boolean }} q
 * @returns {SourceStatus}
 */
export function querySourceStatus(q) {
  if (q.enabled === false) return 'skipped'
  if (q.isPending) return 'pending'
  if (q.isError) return 'error'
  return 'ok'
}

/**
 * @param {Record<string, SourceStatus>} states
 */
export function needsYouAllSourcesReady(states) {
  return Object.values(states)
    .filter((s) => s !== 'skipped')
    .every((s) => s === 'ok')
}

/**
 * @param {Record<string, SourceStatus>} states
 * @returns {string[]}
 */
export function needsYouFailedSourceIds(states) {
  return Object.entries(states)
    .filter(([, s]) => s === 'error')
    .map(([id]) => id)
}

/**
 * @param {Record<string, SourceStatus>} states
 * @param {ReturnType<typeof import('./attentionItems.js').buildAttentionItems>} items
 */
export function needsYouAllClear(states, items) {
  return needsYouAllSourcesReady(states) && items.length === 0
}
