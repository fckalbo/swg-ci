// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import DataLeaksPage from './DataLeaksPage.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

const t = i18n.getFixedT('en-US', 'dataleaks')

const {
  getDlpEvents,
  getDlpFingerprints,
  getDlpExceptions,
  getDlpQueueStatus,
  getDlpQueue,
  getDlpStats,
} = vi.hoisted(() => ({
  getDlpEvents: vi.fn(),
  getDlpFingerprints: vi.fn(),
  getDlpExceptions: vi.fn(),
  getDlpQueueStatus: vi.fn(),
  getDlpQueue: vi.fn(),
  getDlpStats: vi.fn(),
}))

let entitlements = {
  isLoading: false,
  isError: false,
  error: null,
  isDlpEnabled: true,
}

vi.mock('@/features/billing/api/useEntitlements.js', () => ({
  useEntitlements: () => entitlements,
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ canPolicyEdit: true, isAdmin: true, canAuditRead: true }),
}))

vi.mock('@/shared/lib/adminApi.js', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    getDlpEvents,
    getDlpFingerprints,
    getDlpExceptions,
    getDlpQueueStatus,
    getDlpQueue,
    getDlpStats,
  }
})

function renderPage(entry = '/data-leaks') {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter initialEntries={[entry]}>
            <Routes>
              <Route path="/data-leaks" element={<DataLeaksPage />} />
            </Routes>
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return { container, root, qc, cleanup: () => root.unmount() }
}

describe('DataLeaksPage render', () => {
  beforeEach(() => {
    entitlements = { isLoading: false, isError: false, error: null, isDlpEnabled: true }
    getDlpFingerprints.mockResolvedValue({ items: [] })
    getDlpExceptions.mockResolvedValue({ items: [] })
    getDlpQueueStatus.mockResolvedValue({ configured: false })
    getDlpQueue.mockResolvedValue({ items: [] })
    getDlpStats.mockResolvedValue({ violations_intercepted: 0 })
    getDlpEvents.mockResolvedValue({
      items: [
        {
          id: 'evt-1',
          timestamp: new Date().toISOString(),
          user_id: 'alex',
          device_id: 'pc-1',
          dest_host: 'drop.example',
          filename_meta: 'payroll.xlsx',
          case: { case_status: 'open' },
        },
        {
          id: 'evt-2',
          timestamp: new Date().toISOString(),
          user_id: 'sam',
          device_id: 'pc-2',
          dest_host: 'mail.example',
          sensitivity_class: 'Restricted',
          case: { case_status: 'resolved' },
        },
      ],
    })
  })

  afterEach(() => {
    document.body.innerHTML = ''
    vi.clearAllMocks()
  })

  it('shows F06 when DLP is not licensed', async () => {
    entitlements = { isLoading: false, isError: false, error: null, isDlpEnabled: false }
    const { container, cleanup } = renderPage()
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0))
    })
    expect(container.textContent).toContain(t('notLicensedTitle'))
    cleanup()
  })

  it('renders four KPI values on the flagged tab', async () => {
    const { container, cleanup } = renderPage()
    await act(async () => {
      await new Promise((r) => setTimeout(r, 50))
    })
    const cards = container.querySelectorAll('[data-testid="dlp-kpi-card"]')
    expect(cards.length).toBe(4)
    expect(cards[0].textContent).toMatch(/1/)
    cleanup()
  })

  it('shows To review in the review column', async () => {
    const { container, cleanup } = renderPage()
    await act(async () => {
      await new Promise((r) => setTimeout(r, 50))
    })
    expect(container.textContent).toContain(t('reviewToReview'))
    cleanup()
  })

  describe('AI events', () => {
    const ai = (id, risk_action, more) => ({
      id,
      timestamp: new Date().toISOString(),
      user_id: 'ai-user',
      device_id: 'pc-9',
      dest_host: 'chat.example',
      channel: 'ai_prompt',
      risk_action,
      ...more,
      case: { case_status: 'open' },
    })
    const rowText = async (event) => {
      getDlpEvents.mockResolvedValue({ items: [event] })
      const { container, cleanup } = renderPage('/data-leaks?filter=all')
      await act(async () => {
        await new Promise((r) => setTimeout(r, 50))
      })
      const text = container.querySelector('tbody tr')?.textContent ?? ''
      cleanup()
      return text
    }

    it('labels AI events and filters them by channel', async () => {
      getDlpEvents.mockResolvedValue({ items: [ai('a1', 'block')] })
      const { container, cleanup } = renderPage()
      await act(async () => {
        await new Promise((r) => setTimeout(r, 50))
      })
      expect(container.querySelector('tbody tr').textContent).toContain('AI tool')
      expect(getDlpEvents.mock.calls.some(([q]) => q.channel)).toBe(false)
      const chip = [...container.querySelectorAll('button')].find((b) => b.textContent.startsWith('AI tools'))
      await act(async () => {
        chip.click()
      })
      await act(async () => {
        await new Promise((r) => setTimeout(r, 50))
      })
      expect(getDlpEvents.mock.calls.some(([q]) => q.channel === 'ai_prompt' && q.view === 'all')).toBe(true)
      cleanup()
    })

    it('opens already filtered from the AI tools link', async () => {
      getDlpEvents.mockResolvedValue({ items: [] })
      const { cleanup } = renderPage('/data-leaks?channel=ai_prompt')
      await act(async () => {
        await new Promise((r) => setTimeout(r, 50))
      })
      expect(getDlpEvents.mock.calls.some(([q]) => q.channel === 'ai_prompt' && q.view === 'all')).toBe(true)
      cleanup()
    })

    it('reads a preview that would block as a preview', async () => {
      const text = await rowText(ai('a2', 'preview', { ai_would: 'block' }))
      expect(text).toContain('Preview: would block')
      expect(text).not.toMatch(/Blocked/)
    })

    it('reads a preview that would record as a preview', async () => {
      const text = await rowText(ai('a3', 'preview', { ai_would: 'record' }))
      expect(text).toContain('Preview: would record')
    })

    it('reads an exception as allowed', async () => {
      const text = await rowText(ai('a4', 'exception'))
      expect(text).toContain('Allowed by exception')
      expect(text).not.toMatch(/Blocked/)
    })

    it('reads a block as blocked', async () => {
      expect(await rowText(ai('a5', 'block'))).toContain('Blocked')
    })
  })
})
