// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import CategoriesPage from './CategoriesPage.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

const t = i18n.getFixedT('en-US', 'protect')

const { getCategories } = vi.hoisted(() => ({
  getCategories: vi.fn(),
}))

let entitlements = {
  isLoading: false,
  isError: false,
  error: null,
  isCategoryBlockingEnabled: true,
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
    getCategories,
    addCategoryDomains: vi.fn(),
    clearCategory: vi.fn(),
    syncCategoriesToEdge: vi.fn(),
  }
})

function renderPage() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter>
            <CategoriesPage />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return { container, root, cleanup: () => root.unmount() }
}

describe('CategoriesPage honesty', () => {
  beforeEach(() => {
    entitlements = {
      isLoading: false,
      isError: false,
      error: null,
      isCategoryBlockingEnabled: true,
    }
    getCategories.mockResolvedValue({ categories: [] })
  })

  afterEach(() => {
    document.body.innerHTML = ''
    vi.clearAllMocks()
  })

  it('shows edition-honest copy when category_blocking is left out of a signed licence', async () => {
    entitlements = {
      isLoading: false,
      isError: false,
      error: null,
      isCategoryBlockingEnabled: false,
    }
    const { container, cleanup } = renderPage()
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0))
    })
    const text = container.textContent || ''
    expect(text).toContain(t('categories.notLicensedDescription'))
    expect(text).toMatch(/part of this box's edition/i)
    expect(text).toMatch(/signed licence leaves category_blocking out/i)
    expect(text).not.toMatch(/requires an enterprise license/i)
    expect(getCategories).not.toHaveBeenCalled()
    cleanup()
  })

  it('loads categories when the edition entitles category blocking', async () => {
    const { container, cleanup } = renderPage()
    await act(async () => {
      await new Promise((r) => setTimeout(r, 50))
    })
    expect(getCategories).toHaveBeenCalled()
    expect(container.textContent).toContain(t('categories.pageTitle'))
    expect(container.textContent).not.toMatch(/requires an enterprise license/i)
    cleanup()
  })
})
