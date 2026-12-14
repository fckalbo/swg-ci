// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { AddRuleDrawer } from './AddRuleDrawer.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const addWhitelist = vi.fn().mockResolvedValue({ status: 'added' })
const addBlocklist = vi.fn().mockResolvedValue({ status: 'added' })
const setOverride = vi.fn().mockResolvedValue({ status: 'set' })

vi.mock('@/features/protect/api/usePolicyQueries.js', () => ({
  useWhitelistMutations: () => ({
    add: { mutateAsync: addWhitelist, isPending: false, error: null },
    remove: { mutateAsync: vi.fn(), isPending: false, error: null },
  }),
  useBlocklistMutations: () => ({
    add: { mutateAsync: addBlocklist, isPending: false, error: null },
    remove: { mutateAsync: vi.fn(), isPending: false, error: null },
  }),
  useOverrideMutations: () => ({
    add: { mutateAsync: setOverride, isPending: false, error: null },
    remove: { mutateAsync: vi.fn(), isPending: false, error: null },
  }),
}))

vi.mock('@/shared/lib/adminApi.js', () => ({
  getWhitelist: vi.fn().mockResolvedValue({ domains: [], total: 0 }),
  getBlocklist: vi.fn().mockResolvedValue({ domains: [], total: 0 }),
  getSniBypassList: vi.fn().mockResolvedValue({ domains: [] }),
  addSniBypass: vi.fn().mockResolvedValue({ status: 'added' }),
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: { get: vi.fn(), post: vi.fn().mockResolvedValue({ data: {} }) },
}))

function renderDrawer(props = {}) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <AddRuleDrawer open onClose={() => {}} canEdit isAdmin={false} {...props} />
      </QueryClientProvider>,
    )
  })
  return {
    container,
    root,
    cleanup: () =>
      act(() => {
        root.unmount()
      }),
  }
}

async function settle(ms = 0) {
  await act(async () => {
    await new Promise((r) => setTimeout(r, ms))
  })
}

describe('AddRuleDrawer expiry (W3-X)', () => {
  beforeEach(() => {
    addWhitelist.mockClear()
    addBlocklist.mockClear()
    setOverride.mockClear()
  })

  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('offers until presets: 1 day, 7 days, 30 days, a date, never', async () => {
    const { cleanup } = renderDrawer()
    await settle(20)
    const body = document.body.textContent || ''
    // Labels come from protect.json (en-US).
    expect(body).toMatch(/until|expires|never/i)
    const untilGroup = document.querySelector('[data-testid="rule-expiry"]')
    expect(untilGroup, 'rule-expiry control').toBeTruthy()
    const values = [...untilGroup.querySelectorAll('input, option, button, [data-expiry]')]
      .map((el) => el.getAttribute('data-expiry') || el.value || el.textContent || '')
      .join(' ')
      .toLowerCase()
    expect(values).toMatch(/1\s*day|1d|day/)
    expect(values).toMatch(/7/)
    expect(values).toMatch(/30/)
    expect(values).toMatch(/never|permanent|no.?expir/)
    cleanup()
  })

  it('saves an allow rule with a 7-day expires_at by default when until is 7 days', async () => {
    const { cleanup } = renderDrawer()
    await settle(20)
    const domainInput = document.querySelector('#add-rule-domain')
    expect(domainInput).toBeTruthy()
    await act(async () => {
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set
      setter?.call(domainInput, 'vendor.example.com')
      domainInput.dispatchEvent(new Event('input', { bubbles: true }))
    })
    await settle(20)

    const until7 = document.querySelector('[data-expiry="7d"]')
    expect(until7, '7-day until option').toBeTruthy()
    await act(async () => {
      until7.click()
    })
    await settle()

    const save = [...document.querySelectorAll('button')].find((b) =>
      /save/i.test((b.textContent || '').trim()),
    )
    expect(save).toBeTruthy()
    await act(async () => {
      save.click()
    })
    await settle(50)

    expect(addWhitelist).toHaveBeenCalled()
    const arg = addWhitelist.mock.calls[0][0]
    const payload = typeof arg === 'string' ? null : arg
    // Either object { domain, expires_at } or domain string plus second arg — prefer object.
    if (payload && typeof payload === 'object') {
      expect(payload.domain || payload).toBeTruthy()
      expect(payload.expires_at || payload.expiresAt).toBeTruthy()
      const iso = payload.expires_at || payload.expiresAt
      const when = new Date(iso).getTime()
      const lower = Date.now() + 6.5 * 86400_000
      const upper = Date.now() + 7.5 * 86400_000
      expect(when).toBeGreaterThan(lower)
      expect(when).toBeLessThan(upper)
    } else {
      // String domain form: expires must be in a second property of the call.
      expect(addWhitelist.mock.calls[0].length).toBeGreaterThan(1)
      const exp = addWhitelist.mock.calls[0][1]
      expect(exp?.expires_at || exp).toBeTruthy()
    }
    cleanup()
  })
})
