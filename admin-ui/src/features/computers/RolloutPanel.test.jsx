// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import RolloutPanel from './RolloutPanel.jsx'

const get = vi.fn()

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: (...args) => get(...args),
  },
}))

function renderPanel() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <RolloutPanel />
      </QueryClientProvider>,
    )
  })
  return { root, cleanup: () => root.unmount() }
}

describe('RolloutPanel (P10)', () => {
  beforeEach(() => {
    get.mockResolvedValue({
      data: {
        directory: { ok: true },
        summary: { enrolled: 1, refused: 1, never_seen: 1, directory_total: 3 },
        items: [
          { hostname: 'pc-enrolled', state: 'enrolled', last_seen: '2026-12-01T12:00:00Z', ou: 'OU=Laptops' },
          { hostname: 'pc-refused', state: 'refused', reason: 'bad_code', since: '2026-12-01T11:00:00Z', ou: 'OU=Desktops' },
          { hostname: 'pc-waiting', state: 'never_seen', ou: 'OU=Laptops' },
        ],
        page: 1,
        page_size: 50,
        total: 3,
      },
    })
  })

  afterEach(() => {
    document.body.innerHTML = ''
    vi.clearAllMocks()
  })

  it('renders enrolled, refused and waiting rows without an installing state', async () => {
    renderPanel()
    await act(async () => {
      await new Promise((r) => setTimeout(r, 30))
    })
    const text = document.body.textContent || ''
    expect(get).toHaveBeenCalledWith('/admin/endpoints/rollout', expect.anything())
    expect(text).toMatch(/pc-enrolled/i)
    expect(text).toMatch(/pc-refused/i)
    expect(text).toMatch(/pc-waiting/i)
    expect(text.toLowerCase()).not.toContain('installing')
    // Legend: installs are not reported by the PCs yet
    expect(text.toLowerCase()).toMatch(/not reported|not yet|signalées|تُبلِغ|installs are not/i)
  })

  it('shows directory-unreachable copy and still lists enrolled/refused', async () => {
    get.mockResolvedValue({
      data: {
        directory: { ok: false, error: 'directory_unreachable' },
        summary: { enrolled: 1, refused: 1, never_seen: 0, directory_total: null },
        items: [
          { hostname: 'solo-enrolled', state: 'enrolled', last_seen: '2026-12-01T12:00:00Z' },
          { hostname: 'solo-refused', state: 'refused', reason: 'no_seats', since: '2026-12-01T11:00:00Z' },
        ],
        page: 1,
        page_size: 50,
        total: 2,
      },
    })
    renderPanel()
    await act(async () => {
      await new Promise((r) => setTimeout(r, 30))
    })
    const text = document.body.textContent || ''
    expect(text).toMatch(/solo-enrolled/i)
    expect(text).toMatch(/solo-refused/i)
    expect(text.toLowerCase()).toMatch(/directory|annuaire|الدليل|not configured|unreachable|unavailable/i)
  })

  it('shows its own text when the directory sync settings cannot be read (W11 s3 round 6)', async () => {
    get.mockResolvedValue({
      data: {
        directory: { ok: false, error: 'directory_policy_unreadable' },
        summary: { enrolled: 1, refused: 0, never_seen: 0, directory_total: null },
        items: [{ hostname: 'solo-enrolled', state: 'enrolled', last_seen: '2026-12-01T12:00:00Z' }],
        page: 1,
        page_size: 50,
        total: 1,
      },
    })
    renderPanel()
    await act(async () => {
      await new Promise((r) => setTimeout(r, 30))
    })
    const t = i18n.getFixedT(i18n.language, 'computers')
    const text = document.body.textContent || ''
    expect(text).toContain(t('rollout.directoryUnavailableTitle'))
    expect(text).toContain(t('rollout.directoryPolicyUnreadable'))
    expect(text).not.toContain(t('rollout.directoryUnavailable'))
    expect(text).toMatch(/solo-enrolled/i)
  })

  it('keeps the unreachable text for every other directory error', async () => {
    get.mockResolvedValue({
      data: {
        directory: { ok: false, error: 'directory_unreachable' },
        summary: { enrolled: 0, refused: 0, never_seen: 0, directory_total: null },
        items: [],
        page: 1,
        page_size: 50,
        total: 0,
      },
    })
    renderPanel()
    await act(async () => {
      await new Promise((r) => setTimeout(r, 30))
    })
    const t = i18n.getFixedT(i18n.language, 'computers')
    const text = document.body.textContent || ''
    expect(text).toContain(t('rollout.directoryUnavailable'))
    expect(text).not.toContain(t('rollout.directoryPolicyUnreadable'))
  })
})
