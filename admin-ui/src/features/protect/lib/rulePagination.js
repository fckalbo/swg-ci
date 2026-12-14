/**
 * Page sizes the allow/block list API accepts (sidecar/app/admin.py `_POLICY_PAGE_SIZES`).
 * Any other size is a 422 (F-014: the page asked for 5,000 and no role could see the list).
 */
export const RULES_API_PAGE_SIZES = [50, 100, 500, 1000]

/**
 * Most rows one list request asks for: the largest page size the API accepts. The merged
 * view fetches pages of this size. (Before F-014 this name held 5,000 and was sent as is.)
 */
export const CLIENT_FETCH_CAP = 1000

/** The merged view (more than one filter) stops at this many rows per list. */
export const CLIENT_MERGE_CAP = 5000

/**
 * Smallest accepted page size that holds `requested` rows, never above 1,000.
 * @param {unknown} requested
 */
export function apiPageSize(requested) {
  const n = Number(requested)
  if (!Number.isFinite(n) || n <= 0) return RULES_API_PAGE_SIZES[0]
  return RULES_API_PAGE_SIZES.find((size) => size >= n) ?? CLIENT_FETCH_CAP
}

/**
 * Fetch one list in pages of 1,000 until its total or the cap, and merge the pages.
 * Stops early on a short or empty page; drops a domain the server repeats across pages.
 * @param {(p: { page: number, pageSize: number, q: string }) => Promise<{ domains?: string[], total?: number }>} fetchPage
 * @param {{ q?: string, cap?: number, pageSize?: number }} [opts]
 * @returns {Promise<{ domains: string[], total: number, capped: boolean }>}
 */
export async function fetchRulePagesUpToCap(fetchPage, { q = '', cap = CLIENT_MERGE_CAP, pageSize = CLIENT_FETCH_CAP } = {}) {
  const size = apiPageSize(pageSize)
  const maxPages = Math.max(1, Math.ceil(cap / size))
  const seen = new Set()
  /** @type {string[]} */
  const domains = []
  let total = 0
  for (let page = 1; page <= maxPages && domains.length < cap; page += 1) {
    const data = await fetchPage({ page, pageSize: size, q })
    const batch = Array.isArray(data?.domains) ? data.domains : []
    const reported = Number(data?.total)
    if (Number.isFinite(reported)) total = reported
    for (const domain of batch) {
      if (domains.length >= cap) break
      if (seen.has(domain)) continue
      seen.add(domain)
      domains.push(domain)
    }
    if (batch.length < size || page * size >= total) break
  }
  total = Math.max(total, domains.length)
  return { domains, total, capped: domains.length >= cap && total > domains.length }
}

/**
 * Client-side pager over a merged rules list.
 * @param {unknown[]} rows
 * @param {number} page 1-based
 * @param {number} pageSize
 */
export function paginateRuleRows(rows, page, pageSize) {
  const total = rows.length
  const totalPages = Math.max(1, Math.ceil(total / pageSize))
  const safePage = Math.min(Math.max(1, page), totalPages)
  const start = (safePage - 1) * pageSize
  const pageRows = rows.slice(start, start + pageSize)
  return {
    pageRows,
    from: total ? start + 1 : 0,
    to: Math.min(start + pageSize, total),
    total,
    totalPages,
    safePage,
  }
}

/**
 * Whitelist/blocklist lists support server paging when they are the only active filter.
 * @param {Set<string>} filters
 */
export function rulesServerListKind(filters) {
  if (filters.size !== 1) return null
  const only = [...filters][0]
  if (only === 'allow' || only === 'block') return only
  return null
}

/**
 * Merge multiple filter kinds client-side (with a fetch cap on allow/block APIs).
 * @param {Set<string>} filters
 */
export function rulesUseClientMerge(filters) {
  return rulesServerListKind(filters) === null
}

/** @param {{ allowTotal?: number, blockTotal?: number, allowOn: boolean, blockOn: boolean, cap: number }} opts */
export function rulesMergeCapExceeded(opts) {
  const { allowTotal = 0, blockTotal = 0, allowOn, blockOn, cap } = opts
  const exceeded = []
  if (allowOn && allowTotal > cap) exceeded.push('allow')
  if (blockOn && blockTotal > cap) exceeded.push('block')
  return exceeded
}

/**
 * Pager metadata for a server-backed page (rows already match the API page).
 * @param {{ page: number, pageSize: number, total: number, rowCount: number }} opts
 */
export function serverPagerMeta({ page, pageSize, total, rowCount }) {
  const totalPages = Math.max(1, Math.ceil(total / pageSize))
  const safePage = Math.min(Math.max(1, page), totalPages)
  const from = total ? (safePage - 1) * pageSize + 1 : 0
  const to = from ? from + rowCount - 1 : 0
  return { from, to, total, totalPages, safePage }
}
