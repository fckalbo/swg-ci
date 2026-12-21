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

const { getCategories, addCategoryDomains, clearCategory } = vi.hoisted(() => ({
  getCategories: vi.fn(),
  addCategoryDomains: vi.fn(),
  clearCategory: vi.fn(),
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
    addCategoryDomains,
    clearCategory,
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

  // C-02 (broken-hunt 2026-12-21): the API sends `domain_count`; the page read `domains` and so
  // showed every category as off, and the "turn off" path was unreachable.
  const flush = () => act(async () => {
    await new Promise((r) => setTimeout(r, 20))
  })
  const switchFor = (container, name) =>
    [...container.querySelectorAll('article')]
      .find((a) => a.querySelector('h2')?.textContent === name)
      ?.querySelector('button[role="switch"]')

  it('shows a category with domains as on, with its count (domain_count)', async () => {
    getCategories.mockResolvedValue({ categories: [{ id: 'gambling', name: 'Gambling', domain_count: 4 }] })
    const { container, cleanup } = renderPage()
    await flush()
    const gambling = switchFor(container, t('categories.definitions.gambling.name'))
    expect(gambling.getAttribute('aria-checked')).toBe('true')
    expect(gambling.closest('article').textContent).toContain('4')
    expect(gambling.textContent).toContain(t('categories.enabled'))
    const social = switchFor(container, t('categories.definitions.social_media.name'))
    expect(social.getAttribute('aria-checked')).toBe('false')
    cleanup()
  })

  it('turns an on category off (confirm) and an off category on', async () => {
    getCategories.mockResolvedValue({ categories: [{ id: 'gambling', name: 'Gambling', domain_count: 4 }] })
    clearCategory.mockResolvedValue({ category: 'gambling', removed_domains: 4 })
    addCategoryDomains.mockResolvedValue({ added: 5, category: 'social_media' })
    const { container, cleanup } = renderPage()
    await flush()
    await act(async () => switchFor(container, t('categories.definitions.gambling.name')).click())
    const confirm = [...document.querySelectorAll('[role="alertdialog"] button')].find(
      (b) => b.textContent.trim() === t('categories.disable'),
    )
    expect(confirm).toBeTruthy()
    await act(async () => confirm.click())
    await flush()
    expect(clearCategory).toHaveBeenCalledWith('gambling')

    await act(async () => switchFor(container, t('categories.definitions.social_media.name')).click())
    await flush()
    expect(addCategoryDomains).toHaveBeenCalledWith('social_media', expect.arrayContaining(['facebook.com']))
    cleanup()
  })

  it('ships no made-up phishing list: an empty Phishing category cannot be turned on', async () => {
    getCategories.mockResolvedValue({ categories: [] })
    const { container, cleanup } = renderPage()
    await flush()
    const phishing = switchFor(container, t('categories.definitions.phishing.name'))
    expect(phishing.disabled).toBe(true)
    expect(phishing.closest('article').textContent).toContain(t('categories.noStarterList'))
    cleanup()
  })

  it('still lets an old box turn off a Phishing category it turned on', async () => {
    getCategories.mockResolvedValue({ categories: [{ id: 'phishing', name: 'Phishing', domain_count: 3 }] })
    const { container, cleanup } = renderPage()
    await flush()
    const phishing = switchFor(container, t('categories.definitions.phishing.name'))
    expect(phishing.disabled).toBe(false)
    expect(phishing.getAttribute('aria-checked')).toBe('true')
    cleanup()
  })
})
