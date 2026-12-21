/**
 * W8 bell: pure rules over the W8C-1 inbox answers (no React, no fetch).
 *
 * Server shapes (sidecar/app/notifications):
 * - GET /admin/notifications/inbox/summary (bell.py): { available, as_of, stale, scope: 'all' | string[],
 *   counts: { open: {critical, warning, info}, badge, acked, by_category } | null,
 *   mine: { unread, snoozed } | null, top: Row[] (<= 20), unchecked_checks: [{id, label, reason}] }
 * - GET /admin/notifications/inbox (inbox.list_items): { items: Row[], counts, available, scope }
 * - Row: { id, title, summary, what_to_do, severity, category, source, state, count, first_seen,
 *   last_seen, acked_by, link, read, snoozed_until?, resolved_at?, close_reason? }
 *
 * The scope (which categories this person sees) is decided on the server (scope.py); the client only
 * derives the filter chips from the scope the server returned.
 */

export const SEVERITIES = /** @type {const} */ (['critical', 'warning', 'info'])

/** Fixed group order (spec §3.4). */
export const GROUP_ORDER = /** @type {const} */ (['critical', 'warning', 'info', 'handled', 'resolved'])

/** Filter chips in display order → inbox category (preferences.CATEGORIES). */
const FILTER_CATEGORIES = /** @type {const} */ ({
  system: 'system',
  security: 'security',
  dlp: 'dlp',
  licence: 'licence',
  devices: 'devices',
})

/** Categories the server refuses to snooze, and sources (personal.NO_SNOOZE_*). The server still decides. */
const NO_SNOOZE_CATEGORIES = new Set(['system'])
const NO_SNOOZE_SOURCES = new Set(['system', 'settings'])

/**
 * @param {any} summary
 * @returns {{ available: boolean, count: number | null, tone: 'critical' | 'warning' | null, dot: boolean }}
 */
export function bellBadge(summary) {
  if (!summary || summary.available === false || !summary.counts) {
    return { available: false, count: null, tone: null, dot: false }
  }
  const open = summary.counts.open || {}
  const critical = Number(open.critical || 0)
  const warning = Number(open.warning || 0)
  const info = Number(open.info || 0)
  const count = Number.isFinite(Number(summary.counts.badge)) ? Number(summary.counts.badge) : critical + warning
  const tone = critical > 0 ? 'critical' : warning > 0 ? 'warning' : null
  return { available: true, count, tone, dot: count === 0 && info > 0 }
}

/**
 * The full phrase for the bell's accessible name and its status region.
 * The inbox answering `available: false` (or not answering) is "unreachable", never 0 / "No open alerts";
 * only a first read still in flight is "loading".
 * @param {(k: string, o?: object) => string} t
 * @param {any} summary
 * @param {{ pending?: boolean }} [opts]
 */
export function bellPhrase(t, summary, { pending = false } = {}) {
  const b = bellBadge(summary)
  if (!summary && pending) return t('console.bell.loading')
  if (!b.available) return `${t('console.bell.title')}: ${t('tileValue.unreachable')}`
  if (b.count && b.tone) {
    const worst = t(`console.bell.worst.${b.tone}`)
    return b.count === 1
      ? t('console.bell.ariaOpenOne', { count: b.count, worst })
      : t('console.bell.ariaOpenMany', { count: b.count, worst })
  }
  if (b.dot) return t('console.bell.ariaInfoOnly')
  return t('console.bell.ariaNone')
}

/**
 * Filter chips for the categories the server scope allows.
 * @param {'all' | string[] | undefined | null} scope
 */
export function sourceFilters(scope) {
  const allowed = scope === 'all' || scope == null ? null : new Set(scope)
  const chips = [{ id: 'all', category: null }]
  for (const [id, category] of Object.entries(FILTER_CATEGORIES)) {
    if (!allowed || allowed.has(category)) chips.push({ id, category })
  }
  return chips
}

/**
 * @param {{ category?: string }} item
 * @param {string} filterId
 */
export function matchesFilter(item, filterId) {
  if (!filterId || filterId === 'all') return true
  return String(item?.category || '') === FILTER_CATEGORIES[/** @type {keyof typeof FILTER_CATEGORIES} */ (filterId)]
}

/** @param {{ severity?: string, state?: string }} item */
export function groupOf(item) {
  if (item?.state === 'resolved') return 'resolved'
  if (item?.state === 'acknowledged') return 'handled'
  const sev = String(item?.severity || '')
  return SEVERITIES.includes(/** @type {any} */ (sev)) ? sev : 'info'
}

/**
 * @param {any[]} items
 * @param {string} filterId
 * @returns {{ group: string, items: any[] }[]}
 */
export function groupItems(items, filterId = 'all') {
  /** @type {Record<string, any[]>} */
  const by = {}
  for (const it of items || []) {
    if (!matchesFilter(it, filterId)) continue
    const g = groupOf(it)
    ;(by[g] ||= []).push(it)
  }
  return GROUP_ORDER.filter((g) => by[g]?.length).map((g) => ({ group: g, items: by[g] }))
}

/** @param {{ category?: string, source?: string }} item */
export function canSnooze(item) {
  return !(NO_SNOOZE_CATEGORIES.has(String(item?.category || '')) || NO_SNOOZE_SOURCES.has(String(item?.source || '')))
}

/** @param {string} id */
export function itemLink(id) {
  return `/alerts?item=${encodeURIComponent(id)}`
}

/**
 * @param {{ summary: any, isError: boolean, isLoading: boolean, items: any[] }} args
 * @returns {'loading' | 'store-down' | 'empty' | 'default'}
 */
export function panelState({ summary, isError, isLoading, items }) {
  if (summary?.available === false) return 'store-down'
  if (!summary) return isError ? 'store-down' : isLoading ? 'loading' : 'loading'
  if (isError) return 'store-down'
  return (items || []).length ? 'default' : 'empty'
}
