// @vitest-environment happy-dom
/**
 * W4-P r2: Access Requests approve dialog + toast shows real expires_at.
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import i18n from '@/i18n/index.js'
import AccessRequestsPage from './AccessRequestsPage.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const toastFn = vi.fn()
const postAppealApprove = vi.fn()
const approveWildcard = vi.fn()

vi.mock('@/components/ksar/ToastProvider.jsx', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, useToast: () => toastFn }
})

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ canPolicyEdit: true, isAdmin: true }),
}))

vi.mock('@/shared/lib/adminApi.js', () => ({
  getAppeals: vi.fn(async () => ({
    appeals: [
      {
        appeal_id: 'a1',
        id: 'a1',
        url: 'https://temp.example/path',
        wildcard_pattern: '*.temp.example',
        status: 'pending',
        created_at: '2026-03-10T08:00:00+00:00',
      },
    ],
  })),
  getWildcardsSuggested: vi.fn(async () => ({ wildcards: [] })),
  getWildcardsActive: vi.fn(async () => ({ wildcards: [] })),
  postAppealApprove: (...args) => postAppealApprove(...args),
  postAppealDeny: vi.fn(),
  approveWildcard: (...args) => approveWildcard(...args),
  ignoreWildcard: vi.fn(),
  removeWildcard: vi.fn(),
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: { post: vi.fn().mockResolvedValue({ data: { verdict: 'block' } }) },
}))

async function flush() {
  await act(async () => {
    await Promise.resolve()
    await Promise.resolve()
    await Promise.resolve()
  })
}

// Polls in real time. The old version retried 40 microtask flushes (~7 ms, no timer ever ran), so it
// passed or failed by scheduling luck: React Query delivers results through setTimeout. Same predicates.
async function waitFor(predicate, { timeoutMs = 2000 } = {}) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (predicate()) return
    await flush()
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 10))
    })
  }
  if (predicate()) return
  throw new Error('waitFor timed out')
}

function renderPage() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter>
            <AccessRequestsPage />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return { container, root, cleanup: () => root.unmount() }
}

describe('AccessRequestsPage W4-P honesty', () => {
  beforeEach(async () => {
    toastFn.mockReset()
    postAppealApprove.mockReset()
    approveWildcard.mockReset()
    approveWildcard.mockResolvedValue({ status: 'approved', wildcard: '*.temp.example' })
    postAppealApprove.mockResolvedValue({
      status: 'approved',
      appeal_id: 'a1',
      wildcard: '*.temp.example',
      expires_at: '2026-03-17T08:00:00+00:00',
    })
    await i18n.changeLanguage('en-US')
  })

  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('shows page honesty banner without claiming every approval lasts 7 days', async () => {
    const { cleanup } = renderPage()
    await waitFor(() => /apply to everyone/i.test(document.body.textContent || ''))
    const text = document.body.textContent || ''
    expect(text).toMatch(/time-limited|until you remove/i)
    expect(text).not.toMatch(/Approvals from this queue last 7 days/i)
    cleanup()
  })

  it('approve confirm dialog uses everyone / 7-day / normal-rules copy', async () => {
    const { cleanup } = renderPage()
    await waitFor(() => /https:\/\/temp\.example\/path/.test(document.body.textContent || ''))
    const allowBtn = [...document.querySelectorAll('button')].find((b) =>
      /^Allow this site$/i.test((b.textContent || '').trim()),
    )
    expect(allowBtn).toBeTruthy()
    await act(async () => {
      allowBtn.click()
    })
    await flush()
    expect(document.body.textContent).toMatch(/Allow this site for everyone\?/i)
    expect(document.body.textContent).toMatch(
      /Allows this site for everyone who uses the gateway for 7 days\. After that the site follows your normal rules again\./i,
    )
    expect(document.body.textContent).not.toMatch(/blocked again/i)
    cleanup()
  })

  it('approved toast shows formatted expires_at from the approve response', async () => {
    const { cleanup } = renderPage()
    await waitFor(() => /https:\/\/temp\.example\/path/.test(document.body.textContent || ''))
    const allowBtn = [...document.querySelectorAll('button')].find((b) =>
      /^Allow this site$/i.test((b.textContent || '').trim()),
    )
    expect(allowBtn).toBeTruthy()
    await act(async () => {
      allowBtn.click()
    })
    await flush()
    const confirm = [...document.querySelectorAll('button')].filter((b) =>
      /Allow this site/i.test(b.textContent || ''),
    ).at(-1)
    expect(confirm).toBeTruthy()
    await act(async () => {
      confirm.click()
    })
    await waitFor(() => toastFn.mock.calls.length > 0)
    expect(postAppealApprove.mock.calls[0][0]).toBe('a1')
    const toastArg = String(toastFn.mock.calls[0][0] || '')
    expect(toastArg).toMatch(/everyone/i)
    expect(toastArg).not.toMatch(/\{\{expiresAt\}\}/)
    // Real expiry from response (17 Mar 2026), not a hard-coded "7 days" only.
    expect(toastArg).toMatch(/2026|Mar|17/)
    cleanup()
  })

  it('pattern approve confirm and toast say permanent allow for everyone', async () => {
    const { cleanup } = renderPage()
    await waitFor(() => /https:\/\/temp\.example\/path/.test(document.body.textContent || ''))
    const patternBtn = [...document.querySelectorAll('button')].find((b) =>
      /^Allow suggested pattern$/i.test((b.textContent || '').trim()),
    )
    expect(patternBtn).toBeTruthy()
    await act(async () => {
      patternBtn.click()
    })
    await flush()
    expect(document.body.textContent).toMatch(/Allow this pattern for everyone\?/i)
    expect(document.body.textContent).toMatch(/Permanently allows/i)
    expect(document.body.textContent).toMatch(/everyone who uses the gateway/i)
    const confirm = [...document.querySelectorAll('button')].filter((b) =>
      /Allow suggested pattern/i.test(b.textContent || ''),
    ).at(-1)
    expect(confirm).toBeTruthy()
    await act(async () => {
      confirm.click()
    })
    await waitFor(() => toastFn.mock.calls.length > 0)
    expect(approveWildcard.mock.calls[0][0]).toBe('*.temp.example')
    const toastArg = String(toastFn.mock.calls[0][0] || '')
    expect(toastArg).toMatch(/everyone/i)
    expect(toastArg).toMatch(/permanent/i)
    expect(toastArg).not.toMatch(/7 days/i)
    cleanup()
  })
})
