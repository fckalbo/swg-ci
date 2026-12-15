// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import BackupPage from './BackupPage.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import { api } from '@/shared/lib/api.js'

const authState = { isAdmin: true, isSuperadmin: true, isAuditReader: true }

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => authState,
}))

function renderPage(Page) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter>
            <Page />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return {
    container,
    cleanup: () => {
      act(() => root.unmount())
      container.remove()
    },
  }
}

describe('BackupPage upload', () => {
  afterEach(() => {
    vi.restoreAllMocks()
    document.body.innerHTML = ''
    authState.isSuperadmin = true
  })

  it('upload control posts multipart to /api/backup/upload', async () => {
    vi.spyOn(api, 'get').mockImplementation((url) => {
      if (url === '/api/backups') {
        return Promise.resolve({ data: { backups: [] } })
      }
      return Promise.reject(new Error(`unexpected get ${url}`))
    })
    const post = vi.spyOn(api, 'post').mockResolvedValue({
      data: { filename: 'swg-backup-20261210T120000Z-qa.json.gz', status: 'uploaded' },
    })

    const { container, cleanup } = renderPage(BackupPage)
    await act(async () => {
      await new Promise((r) => setTimeout(r, 30))
    })

    const input = container.querySelector('input[type="file"]')
    expect(input).toBeTruthy()

    const file = new File([new Uint8Array([0x1f, 0x8b])], 'swg-backup-20261210T120000Z-qa.json.gz', {
      type: 'application/gzip',
    })
    await act(async () => {
      const dt = new DataTransfer()
      dt.items.add(file)
      input.files = dt.files
      input.dispatchEvent(new Event('change', { bubbles: true }))
      await new Promise((r) => setTimeout(r, 40))
    })

    const uploadCall = post.mock.calls.find((c) => c[0] === '/api/backup/upload')
    expect(uploadCall).toBeTruthy()
    expect(uploadCall[1]).toBeInstanceOf(FormData)
    cleanup()
  })

  it('surfaces upload API errors', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({ data: { backups: [] } })
    vi.spyOn(api, 'post').mockRejectedValue({
      response: { status: 400, data: { detail: 'Backup too large when decompressed' } },
      message: 'Request failed',
    })

    const { container, cleanup } = renderPage(BackupPage)
    await act(async () => {
      await new Promise((r) => setTimeout(r, 30))
    })
    const input = container.querySelector('input[type="file"]')
    const file = new File([new Uint8Array([0x1f, 0x8b])], 'swg-backup-20261210T120000Z-qa.json.gz', {
      type: 'application/gzip',
    })
    await act(async () => {
      const dt = new DataTransfer()
      dt.items.add(file)
      input.files = dt.files
      input.dispatchEvent(new Event('change', { bubbles: true }))
      await new Promise((r) => setTimeout(r, 50))
    })

    expect(container.textContent).toMatch(/too large|upload|failed|nothing changed|decompressed/i)
    cleanup()
  })
})

const PRE_INTEGRITY_FILE = 'swg-backup-20240101T000000Z-pre.json.gz'

function setInputValue(el, value) {
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set
  act(() => {
    setter.call(el, value)
    el.dispatchEvent(new Event('input', { bubbles: true }))
    el.dispatchEvent(new Event('change', { bubbles: true }))
  })
}

async function openRestoreDialog(container) {
  await act(async () => {
    await new Promise((r) => setTimeout(r, 30))
  })
  const restoreBtn = [...container.querySelectorAll('button')].find((b) => b.textContent?.includes('Restore'))
  expect(restoreBtn).toBeTruthy()
  await act(async () => {
    restoreBtn.click()
  })
  await act(async () => {
    await new Promise((r) => setTimeout(r, 20))
  })
}

async function typeConfirmWord(word) {
  const input = document.body.querySelector('input[id$="confirm"]')
  expect(input).toBeTruthy()
  setInputValue(input, word)
  await act(async () => {
    await new Promise((r) => setTimeout(r, 0))
  })
}

async function clickDialogConfirm(labelRe) {
  const btn = [...document.body.querySelectorAll('button')].find(
    (b) => labelRe.test(b.textContent || '') && !b.disabled,
  )
  expect(btn).toBeTruthy()
  await act(async () => {
    btn.click()
    await new Promise((r) => setTimeout(r, 50))
  })
}

describe('BackupPage restore pre-integrity warn+confirm (P2)', () => {
  afterEach(() => {
    vi.restoreAllMocks()
    document.body.innerHTML = ''
    authState.isSuperadmin = true
  })

  it('warns then restores when verify reports missing integrity (API-permitted path)', async () => {
    vi.spyOn(api, 'get').mockImplementation((url) => {
      if (url === '/api/backups') {
        return Promise.resolve({
          data: {
            backups: [
              {
                filename: PRE_INTEGRITY_FILE,
                created_at: '2024-01-01T00:00:00Z',
                counts: { whitelist: 1, blocklist: 0, overrides: 0 },
              },
            ],
          },
        })
      }
      return Promise.reject(new Error(`unexpected get ${url}`))
    })
    const post = vi.spyOn(api, 'post').mockImplementation((url) => {
      if (url === '/api/backup/verify') {
        return Promise.reject({
          response: { status: 400, data: { detail: 'Backup missing integrity.sha256' } },
          message: 'Request failed',
        })
      }
      if (url === '/api/backup/restore') {
        return Promise.resolve({
          data: {
            status: 'restored',
            filename: PRE_INTEGRITY_FILE,
            warnings: [
              'This backup has no integrity.sha256 (made before r1.1.0 integrity): hash verify was skipped.',
            ],
          },
        })
      }
      return Promise.reject(new Error(`unexpected post ${url}`))
    })

    const { container, cleanup } = renderPage(BackupPage)
    await openRestoreDialog(container)

    await typeConfirmWord('replace')
    await clickDialogConfirm(/Confirm restore/i)

    // After missing-integrity verify: warn+confirm UI — not a hard block (matches API).
    expect(document.body.textContent).toMatch(/hash verify was skipped|Continue restore without hash|type ["']?continue["']?/i)
    expect(post.mock.calls.filter((c) => c[0] === '/api/backup/restore')).toHaveLength(0)

    const continueInput = document.body.querySelector('input[id$="confirm"]')
    expect(continueInput).toBeTruthy()
    setInputValue(continueInput, 'continue')
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0))
    })
    const continueBtn = [...document.body.querySelectorAll('button')].find((b) =>
      /Continue restore without hash/i.test(b.textContent || ''),
    )
    expect(continueBtn).toBeTruthy()
    expect(continueBtn.disabled).toBe(false)
    await act(async () => {
      continueBtn.click()
      await new Promise((r) => setTimeout(r, 50))
    })

    const restoreCalls = post.mock.calls.filter((c) => c[0] === '/api/backup/restore')
    expect(restoreCalls).toHaveLength(1)
    expect(restoreCalls[0][1]).toEqual({ filename: PRE_INTEGRITY_FILE, confirm: true })
    const verifyCalls = post.mock.calls.filter((c) => c[0] === '/api/backup/verify')
    expect(verifyCalls.length).toBeGreaterThanOrEqual(1)
    cleanup()
  })

  it('still hard-blocks restore when integrity digest is present but wrong', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({
      data: {
        backups: [
          {
            filename: 'swg-backup-20261210T120000Z-bad.json.gz',
            created_at: '2026-12-10T12:00:00Z',
            counts: { whitelist: 1, blocklist: 0, overrides: 0 },
          },
        ],
      },
    })
    const post = vi.spyOn(api, 'post').mockImplementation((url) => {
      if (url === '/api/backup/verify') {
        return Promise.reject({
          response: { status: 400, data: { detail: 'Backup integrity check failed' } },
          message: 'Request failed',
        })
      }
      if (url === '/api/backup/restore') {
        return Promise.resolve({ data: { status: 'restored' } })
      }
      return Promise.reject(new Error(`unexpected post ${url}`))
    })

    const { container, cleanup } = renderPage(BackupPage)
    await openRestoreDialog(container)
    await typeConfirmWord('replace')
    await clickDialogConfirm(/Confirm restore|Confirm/i)

    expect(post.mock.calls.some((c) => c[0] === '/api/backup/restore')).toBe(false)
    expect(document.body.textContent).toMatch(/integrity check failed|Nothing changed|failed/i)
    expect(document.body.textContent).not.toMatch(/type continue|Continue restore without hash/i)
    cleanup()
  })
})
