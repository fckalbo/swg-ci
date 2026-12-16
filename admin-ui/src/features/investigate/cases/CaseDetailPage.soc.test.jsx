// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import CaseDetailPage from './CaseDetailPage.jsx'

const h = vi.hoisted(() => ({
  auth: {
    isAdmin: false,
    isSocAnalyst: true,
    canCaseAct: true,
    canAuditRead: false,
    canSocRead: true,
  },
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => h.auth,
}))

vi.mock('@tanstack/react-query', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    useQuery: () => ({
      data: {
        case: {
          case_id: 'case-1',
          status: 'open',
          one_screen: { sources: [] },
          timeline: [],
          timeline_by_source: {},
        },
      },
      isPending: false,
      isError: false,
    }),
    useMutation: () => ({ mutate: vi.fn(), isPending: false, isError: false }),
  }
})

/** Action controls: every button except the timeline source tabs (role="tab", navigation only). */
function actionButtons(container) {
  return [...container.querySelectorAll('button:not([role="tab"])')].map((b) => b.textContent || '')
}

function renderPage() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient()
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter initialEntries={['/cases/case-1']}>
            <Routes>
              <Route path="/cases/:caseId" element={<CaseDetailPage />} />
            </Routes>
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return { container, cleanup: () => root.unmount() }
}

describe('CaseDetailPage soc_analyst write controls', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    h.auth = { isAdmin: false, isSocAnalyst: true, canCaseAct: true, canAuditRead: false, canSocRead: true }
  })

  it('shows take/false-alarm for soc but not export (server refuses export)', () => {
    const { container, cleanup } = renderPage()
    const buttons = [...container.querySelectorAll('button')].map((b) => b.textContent || '')
    expect(buttons.some((t) => /take|investigat/i.test(t))).toBe(true)
    expect(buttons.some((t) => /false/i.test(t))).toBe(true)
    expect(buttons.some((t) => /export/i.test(t))).toBe(false)
    expect(container.textContent || '').not.toMatch(/Export/i)
    expect(actionButtons(container)).toEqual(['Take this case', 'Mark false alarm'])
    cleanup()
  })

  it('hides case act buttons for auditor (no canCaseAct)', () => {
    h.auth = { isAdmin: false, isSocAnalyst: false, canCaseAct: false, canAuditRead: true }
    const { container, cleanup } = renderPage()
    const buttons = [...container.querySelectorAll('button')].map((b) => b.textContent || '')
    expect(buttons.some((t) => /take|export|false/i.test(t))).toBe(false)
    expect(container.textContent || '').not.toMatch(/Export/i)
    // No action control at all; only the timeline source tabs remain.
    expect(actionButtons(container)).toEqual([])
    cleanup()
  })
})

