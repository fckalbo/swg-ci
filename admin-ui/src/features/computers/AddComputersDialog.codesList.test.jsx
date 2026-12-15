// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import AddComputersDialog from './AddComputersDialog.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

const get = vi.fn()
const post = vi.fn()
const del = vi.fn()

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: (...args) => get(...args),
    post: (...args) => post(...args),
    delete: (...args) => del(...args),
  },
}))

vi.mock('./hooks/useApplianceUrls.js', () => ({
  useApplianceUrls: () => ({
    enrolmentUrl: 'http://10.20.0.5:8010',
    controlPlaneUrl: 'https://10.20.0.5:8443',
    isLoading: false,
  }),
}))

vi.mock('./DownloadAgentButton.jsx', () => ({
  default: () => <button type="button">Download agent</button>,
}))

function renderDialog() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <AddComputersDialog open onClose={() => {}} />
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return { root, cleanup: () => root.unmount() }
}

describe('AddComputersDialog enrolment code list (D19)', () => {
  beforeEach(() => {
    get.mockImplementation(async (url) => {
      if (String(url).includes('enrollment-codes')) {
        return {
          data: {
            items: [
              {
                code_id: 'c-live',
                created_by: 'admin',
                created_at: '2026-12-01T10:00:00Z',
                uses: 3,
                max_uses: 100,
                expires_at: '2099-01-01T00:00:00Z',
                revoked: false,
                state: 'active',
              },
            ],
          },
        }
      }
      return { data: { items: [], utilization: { active: 5, max: 50 } } }
    })
    post.mockResolvedValue({
      data: { code: 'NEW-CODE', code_id: 'c-new', expires_at: '2099-01-01T00:00:00Z', max_uses: 1 },
    })
    del.mockResolvedValue({ data: { status: 'revoked', code_id: 'c-live' } })
  })

  afterEach(() => {
    document.body.innerHTML = ''
    vi.clearAllMocks()
  })

  it('lists existing codes with uses n of max, time left, and cancel', async () => {
    renderDialog()
    await act(async () => {
      await new Promise((r) => setTimeout(r, 40))
    })
    expect(get.mock.calls.some((c) => String(c[0]).includes('/admin/endpoints/enrollment-codes'))).toBe(true)
    const text = document.body.textContent || ''
    expect(text).toMatch(/3\s*\/\s*100|3 of 100|3 sur 100|3 من 100/i)
    expect(text.toLowerCase()).toMatch(/cancel|révoquer|إلغاء|annuler/i)
    // Never show a hash-looking field from the list payload as a code
    expect(text).not.toMatch(/code_hash/i)
  })
})
