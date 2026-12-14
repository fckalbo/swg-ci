// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import RulesTab from './RulesTab.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

const t = i18n.getFixedT('en-US', 'dataleaks')

const { getDlpPolicy, getDlpCustomRules } = vi.hoisted(() => ({
  getDlpPolicy: vi.fn(),
  getDlpCustomRules: vi.fn(),
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ canPolicyEdit: true, isAdmin: true }),
}))

vi.mock('@/components/ksar/ToastProvider.jsx', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    useToast: () => vi.fn(),
  }
})

vi.mock('@/shared/lib/adminApi.js', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    getDlpPolicy,
    getDlpCustomRules,
    putDlpPolicy: vi.fn(),
    classifyDlpPreview: vi.fn(),
    deleteDlpCustomRule: vi.fn(),
    postDlpCustomRule: vi.fn(),
  }
})

function renderRules() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ToastProvider>
            <RulesTab />
          </ToastProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    )
  })
  return { container, qc, cleanup: () => root.unmount() }
}

describe('RulesTab render', () => {
  beforeEach(() => {
    getDlpCustomRules.mockResolvedValue({ items: [] })
  })

  afterEach(() => {
    document.body.innerHTML = ''
    vi.clearAllMocks()
  })

  it('hides Save when policy load fails', async () => {
    getDlpPolicy.mockRejectedValue(new Error('network'))
    const { container, cleanup } = renderRules()
    await act(async () => {
      await new Promise((r) => setTimeout(r, 50))
    })
    expect(container.textContent).toContain(t('rulesLoadError'))
    expect(container.querySelector('[data-testid="dlp-policy-save"]')).toBeNull()
    cleanup()
  })
})
