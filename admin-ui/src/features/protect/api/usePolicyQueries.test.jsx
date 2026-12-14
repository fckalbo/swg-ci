// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { useBlocklistQuery, useWhitelistQuery } from './usePolicyQueries.js'

/** sidecar/app/admin.py `_POLICY_PAGE_SIZES`: any other page_size is a 422. */
const API_SIZES = [50, 100, 500, 1000]
const calls = []

function fakeList(kind, size) {
  const all = Array.from({ length: size }, (_, i) => `${kind}${String(i).padStart(5, '0')}.example`)
  return async (_tenant, { page = 1, pageSize = 50, q = '' } = {}) => {
    calls.push({ kind, page, pageSize, q })
    if (!API_SIZES.includes(pageSize)) {
      const err = new Error('Request failed with status code 422')
      err.response = { status: 422, data: { detail: 'page_size must be one of [50, 100, 500, 1000]' } }
      throw err
    }
    const start = (page - 1) * pageSize
    return { domains: all.slice(start, start + pageSize), total: all.length, page, page_size: pageSize }
  }
}

vi.mock('@/shared/lib/adminApi.js', () => ({
  getWhitelist: vi.fn((...a) => fakeList('allow', 1500)(...a)),
  getBlocklist: vi.fn((...a) => fakeList('block', 30)(...a)),
  getOverrides: vi.fn(),
  addToWhitelist: vi.fn(),
  addToBlocklist: vi.fn(),
  deleteFromWhitelist: vi.fn(),
  deleteFromBlocklist: vi.fn(),
  setOverride: vi.fn(),
  removeOverride: vi.fn(),
}))

/** Render one hook and return a ref to its latest result. */
async function renderHook(useHook) {
  const result = { current: null }
  function Probe() {
    result.current = useHook()
    return null
  }
  const container = document.createElement('div')
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => {
    root.render(
      <QueryClientProvider client={qc}>
        <Probe />
      </QueryClientProvider>,
    )
  })
  for (let i = 0; i < 20 && result.current?.isPending; i += 1) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 5))
    })
  }
  return { result, unmount: () => root.unmount() }
}

describe('usePolicyQueries page sizes (F-014)', () => {
  afterEach(() => {
    calls.length = 0
  })

  it('merged view fetches every page of 1,000 and never a refused size', async () => {
    const { result, unmount } = await renderHook(() =>
      useWhitelistQuery('global', { merge: true, q: '' }),
    )
    expect(result.current.error).toBeNull()
    expect(result.current.data.domains).toHaveLength(1500)
    expect(result.current.data.total).toBe(1500)
    expect(calls.map((c) => c.pageSize)).toEqual([1000, 1000])
    unmount()
  })

  it('a page size the API refuses is sent as an accepted one', async () => {
    const { result, unmount } = await renderHook(() =>
      useBlocklistQuery('global', { page: 1, pageSize: 8, q: '' }),
    )
    expect(result.current.error).toBeNull()
    expect(result.current.data.domains).toHaveLength(30)
    expect(calls.every((c) => API_SIZES.includes(c.pageSize))).toBe(true)
    unmount()
  })

  it('the old merge request of 5,000 rows is never sent', async () => {
    const { result, unmount } = await renderHook(() =>
      useWhitelistQuery('global', { page: 1, pageSize: 5000, q: '' }),
    )
    expect(result.current.error).toBeNull()
    expect(calls.every((c) => c.pageSize <= 1000)).toBe(true)
    unmount()
  })
})
