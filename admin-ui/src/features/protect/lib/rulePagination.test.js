import { describe, expect, it } from 'vitest'
import {
  CLIENT_FETCH_CAP,
  CLIENT_MERGE_CAP,
  RULES_API_PAGE_SIZES,
  apiPageSize,
  fetchRulePagesUpToCap,
  paginateRuleRows,
  rulesMergeCapExceeded,
  rulesServerListKind,
  rulesUseClientMerge,
  serverPagerMeta,
} from './rulePagination.js'

/** The list API (sidecar/app/admin.py `_POLICY_PAGE_SIZES`) answers 422 to any other size. */
const API_SIZES = [50, 100, 500, 1000]

/** A fake list API that refuses sizes the real one refuses, and records every call. */
function fakeListApi(domains) {
  const calls = []
  async function fetchPage({ page, pageSize, q }) {
    calls.push({ page, pageSize, q })
    if (!API_SIZES.includes(pageSize)) {
      throw new Error(`page_size must be one of [50, 100, 500, 1000] (got ${pageSize})`)
    }
    const start = (page - 1) * pageSize
    return { domains: domains.slice(start, start + pageSize), total: domains.length, page, page_size: pageSize }
  }
  return { calls, fetchPage }
}

const domainList = (n) => Array.from({ length: n }, (_, i) => `d${String(i).padStart(5, '0')}.example`)

describe('rulePagination', () => {
  it('pages merged rows without repeating across pages', () => {
    const rows = Array.from({ length: 5 }, (_, i) => ({ domain: `d${i}` }))
    const p1 = paginateRuleRows(rows, 1, 2)
    const p2 = paginateRuleRows(rows, 2, 2)
    expect(p1.pageRows.map((r) => r.domain)).toEqual(['d0', 'd1'])
    expect(p2.pageRows.map((r) => r.domain)).toEqual(['d2', 'd3'])
    expect(p1.total).toBe(5)
    expect(p2.from).toBe(3)
    expect(p2.to).toBe(4)
  })

  it('uses server paging only for a single allow or block filter', () => {
    expect(rulesServerListKind(new Set(['allow']))).toBe('allow')
    expect(rulesServerListKind(new Set(['block']))).toBe('block')
    expect(rulesServerListKind(new Set(['allow', 'block']))).toBe(null)
    expect(rulesServerListKind(new Set(['forced']))).toBe(null)
    expect(rulesUseClientMerge(new Set(['allow']))).toBe(false)
    expect(rulesUseClientMerge(new Set(['allow', 'block']))).toBe(true)
  })

  it('server pager uses API total and current row count', () => {
    const meta = serverPagerMeta({ page: 2, pageSize: 50, total: 120, rowCount: 50 })
    expect(meta.from).toBe(51)
    expect(meta.to).toBe(100)
    expect(meta.total).toBe(120)
    expect(meta.safePage).toBe(2)
    expect(meta.totalPages).toBe(3)
  })

  it('flags allow/block totals beyond the client merge cap', () => {
    expect(
      rulesMergeCapExceeded({
        allowOn: true,
        blockOn: true,
        allowTotal: 100,
        blockTotal: CLIENT_MERGE_CAP + 1,
        cap: CLIENT_MERGE_CAP,
      }),
    ).toEqual(['block'])
  })
})

describe('rulePagination: never ask the API for more than 1,000 rows (F-014)', () => {
  it('the merge page size is one the API accepts, and never above 1,000', () => {
    expect(RULES_API_PAGE_SIZES).toEqual(API_SIZES)
    expect(API_SIZES).toContain(CLIENT_FETCH_CAP)
    expect(CLIENT_FETCH_CAP).toBeLessThanOrEqual(1000)
    expect(CLIENT_MERGE_CAP).toBe(5000)
  })

  it('apiPageSize maps any request onto an accepted size, never above 1,000', () => {
    for (const n of [0, 1, 5, 8, 49, 50, 51, 100, 101, 499, 500, 501, 1000, 1001, CLIENT_MERGE_CAP, 1e9, NaN]) {
      const size = apiPageSize(n)
      expect(API_SIZES, `apiPageSize(${n}) = ${size}`).toContain(size)
      expect(size).toBeLessThanOrEqual(1000)
    }
    expect(apiPageSize(8)).toBe(50)
    expect(apiPageSize(100)).toBe(100)
    expect(apiPageSize(101)).toBe(500)
    expect(apiPageSize(CLIENT_MERGE_CAP)).toBe(1000)
  })

  it('fetches pages of 1,000 until the total and merges them', async () => {
    const all = domainList(2345)
    const api = fakeListApi(all)
    const out = await fetchRulePagesUpToCap(api.fetchPage, { q: 'd0' })
    expect(api.calls.map((c) => c.page)).toEqual([1, 2, 3])
    expect(api.calls.every((c) => c.pageSize === 1000 && c.q === 'd0')).toBe(true)
    expect(out.domains).toEqual(all)
    expect(out.total).toBe(2345)
    expect(out.capped).toBe(false)
  })

  it('stops at the 5,000 cap and says the list was capped', async () => {
    const api = fakeListApi(domainList(7200))
    const out = await fetchRulePagesUpToCap(api.fetchPage, { q: '' })
    expect(api.calls.map((c) => c.page)).toEqual([1, 2, 3, 4, 5])
    expect(api.calls.every((c) => c.pageSize <= 1000)).toBe(true)
    expect(out.domains).toHaveLength(5000)
    expect(out.total).toBe(7200)
    expect(out.capped).toBe(true)
  })

  it('one page is enough for a small list', async () => {
    const api = fakeListApi(['a.example', 'b.example'])
    const out = await fetchRulePagesUpToCap(api.fetchPage, {})
    expect(api.calls).toHaveLength(1)
    expect(out).toEqual({ domains: ['a.example', 'b.example'], total: 2, capped: false })
  })

  it('stops on a short or empty page and drops repeats across pages', async () => {
    const pages = {
      1: { domains: domainList(1000), total: 3000 },
      2: { domains: [...domainList(1000).slice(990), 'x.example'], total: 3000 },
      3: { domains: [], total: 3000 },
    }
    const calls = []
    const out = await fetchRulePagesUpToCap(async ({ page }) => {
      calls.push(page)
      return pages[page]
    }, {})
    expect(calls).toEqual([1, 2])
    expect(out.domains).toHaveLength(1001)
    expect(new Set(out.domains).size).toBe(1001)
  })
})
