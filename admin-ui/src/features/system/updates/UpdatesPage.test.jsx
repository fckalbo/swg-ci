// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import UpdatesPage, { isRunning, isSingleNode, rollbackOffered, sameRelease } from './UpdatesPage.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import { api } from '@/shared/lib/api.js'

const authState = { isAdmin: true, isSuperadmin: true, isAuditReader: true }

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => authState,
}))

const UPLOAD_ID = '0123456789abcdef0123456789abcdef'

function baseStatus(extra = {}) {
  return {
    host_available: true,
    phase: 'idle',
    installed_image_tag: 'r1.1.0-p99e3f1a9',
    installed_release_version: 'r1.1.0',
    previous_version: null,
    task: null,
    upload: null,
    busy: false,
    upload_max_bytes: 8 * 1024 ** 3,
    layout: 'lite',
    backup_max_age_seconds: 1800,
    ...extra,
  }
}

async function settle(ms = 40) {
  await act(async () => {
    await new Promise((r) => setTimeout(r, ms))
  })
}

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
            <UpdatesPage />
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

function buttonByText(text) {
  return [...document.querySelectorAll('button')].find((b) => b.textContent.includes(text))
}

async function pickFile(container, file) {
  const input = container.querySelector('input[type="file"]')
  expect(input).toBeTruthy()
  await act(async () => {
    const dt = new DataTransfer()
    dt.items.add(file)
    input.files = dt.files
    input.dispatchEvent(new Event('change', { bubbles: true }))
    await new Promise((r) => setTimeout(r, 40))
  })
}

async function typeConfirm(word) {
  const field = document.querySelector('.ksar-dialog input')
  expect(field).toBeTruthy()
  await act(async () => {
    const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set
    setter.call(field, word)
    field.dispatchEvent(new Event('input', { bubbles: true }))
    await new Promise((r) => setTimeout(r, 10))
  })
}

async function click(el) {
  await act(async () => {
    el.click()
    await new Promise((r) => setTimeout(r, 30))
  })
}

describe('UpdatesPage', () => {
  afterEach(() => {
    vi.restoreAllMocks()
    document.body.innerHTML = ''
    authState.isSuperadmin = true
  })

  it('shows the installed version and state, uploads the raw tar, checks, then installs only after typed confirm', async () => {
    let status = baseStatus()
    vi.spyOn(api, 'get').mockImplementation((url) => {
      if (url === '/api/update/status') return Promise.resolve({ data: status })
      return Promise.reject(new Error(`unexpected get ${url}`))
    })
    const post = vi.spyOn(api, 'post').mockImplementation((url) => {
      if (url === '/api/update/upload') {
        status = baseStatus({ upload: { upload_id: UPLOAD_ID, bytes: 2048, members: 6 } })
        return Promise.resolve({ data: { upload_id: UPLOAD_ID, bytes: 2048, members: 6 } })
      }
      if (url === '/api/update/verify') {
        return Promise.resolve({ data: { ok: true, upload_id: UPLOAD_ID, release_version: 'r1.1.1', edition: 'lite' } })
      }
      if (url === '/api/update/start') return Promise.resolve({ data: { ok: true } })
      return Promise.reject(new Error(`unexpected post ${url}`))
    })

    const { container, cleanup } = renderPage()
    await settle()
    expect(container.querySelector('[data-testid="update-current"]').textContent).toContain('r1.1.0')
    expect(container.querySelector('[data-testid="update-phase"]').textContent).toContain('No update running')
    expect(container.textContent).toContain('offline for about 5 to 15 minutes')
    expect(container.textContent).not.toMatch(/zero[- ]downtime(?! guarantee)/i)

    await pickFile(container, new File([new Uint8Array(2048)], 'amastan-update-lite-r1.1.1.tar', { type: 'application/x-tar' }))
    const up = post.mock.calls.find((c) => c[0] === '/api/update/upload')
    expect(up).toBeTruthy()
    expect(up[1]).toBeInstanceOf(File)
    expect(up[1]).not.toBeInstanceOf(FormData)
    expect(up[2].headers['Content-Type']).toBe('application/x-tar')
    await settle()

    const install = buttonByText('Install update')
    expect(install.disabled).toBe(true)
    await click(buttonByText('Check signature'))
    const ver = post.mock.calls.find((c) => c[0] === '/api/update/verify')
    expect(ver[1]).toEqual({ upload_id: UPLOAD_ID })
    expect(container.textContent).toContain('Nothing has been changed yet')
    expect(buttonByText('Install update').disabled).toBe(false)

    await click(buttonByText('Install update'))
    const dialog = document.querySelector('.ksar-dialog')
    expect(dialog.textContent).toContain('Install version r1.1.1?')
    expect(dialog.textContent).toContain('The agent on your PCs is not changed.')
    expect(dialog.textContent).toContain('30 minutes')
    const confirm = [...dialog.querySelectorAll('button')].find((b) => b.textContent === 'Install')
    expect(confirm.disabled).toBe(true)
    await click(confirm)
    expect(post.mock.calls.some((c) => c[0] === '/api/update/start')).toBe(false)
    await typeConfirm('update')
    await click([...document.querySelector('.ksar-dialog').querySelectorAll('button')].find((b) => b.textContent === 'Install'))
    const start = post.mock.calls.find((c) => c[0] === '/api/update/start')
    expect(start[1]).toEqual({ upload_id: UPLOAD_ID, action: 'apply' })
    cleanup()
  })

  it('after Install follows the host: the file it removes at the end is not shown as stored', async () => {
    let status = baseStatus()
    vi.spyOn(api, 'get').mockImplementation(() => Promise.resolve({ data: status }))
    vi.spyOn(api, 'post').mockImplementation((url) => {
      if (url === '/api/update/upload') {
        status = baseStatus({ upload: { upload_id: UPLOAD_ID, bytes: 2048, members: 6 } })
        return Promise.resolve({ data: { upload_id: UPLOAD_ID, bytes: 2048, members: 6 } })
      }
      if (url === '/api/update/verify') {
        return Promise.resolve({ data: { ok: true, upload_id: UPLOAD_ID, release_version: 'r1.1.1', edition: 'lite' } })
      }
      if (url === '/api/update/start') {
        // The install ran and ended: the host removed the update file (W4-U r3 follow-up 4).
        status = baseStatus({ phase: 'done', upload: null, previous_kept: true, previous_version: 'r1.1.0' })
        return Promise.resolve({ data: { ok: true } })
      }
      return Promise.reject(new Error(`unexpected post ${url}`))
    })
    const { container, cleanup } = renderPage()
    await settle()
    await pickFile(container, new File([new Uint8Array(2048)], 'u.tar', { type: 'application/x-tar' }))
    await settle()
    expect(container.querySelector('[data-testid="update-stored"]')).not.toBeNull()
    await click(buttonByText('Check signature'))
    await click(buttonByText('Install update'))
    await typeConfirm('update')
    await click([...document.querySelector('.ksar-dialog').querySelectorAll('button')].find((b) => b.textContent === 'Install'))
    await settle()
    expect(container.querySelector('[data-testid="update-stored"]')).toBeNull()
    expect(buttonByText('Check signature')).toBeUndefined()
    cleanup()
  })

  it('refuses a file over the cap before sending anything', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({ data: baseStatus({ upload_max_bytes: 1024 }) })
    const post = vi.spyOn(api, 'post')
    const { container, cleanup } = renderPage()
    await settle()
    await pickFile(container, new File([new Uint8Array(4096)], 'big.tar', { type: 'application/x-tar' }))
    expect(post).not.toHaveBeenCalled()
    expect(container.textContent).toContain('Nothing was uploaded')
    cleanup()
  })

  it('shows the refusal when the check fails and keeps Install off', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({
      data: baseStatus({ upload: { upload_id: UPLOAD_ID, bytes: 10, members: 3 } }),
    })
    vi.spyOn(api, 'post').mockRejectedValue({
      response: { status: 409, data: { detail: 'update: signature verification failed' } },
    })
    const { container, cleanup } = renderPage()
    await settle()
    await click(buttonByText('Check signature'))
    expect(container.textContent).toContain('could not be verified')
    expect(container.textContent).toContain('signature verification failed')
    expect(buttonByText('Install update').disabled).toBe(true)
    cleanup()
  })

  it('shows the pre-check warnings from the check, and they do not block Install (W9-4 R3b)', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({
      data: baseStatus({ upload: { upload_id: UPLOAD_ID, bytes: 10, members: 3 } }),
    })
    const msg =
      'After this update, company sign-in reaches your directory from the management address 192.0.2.10. ' +
      'These domain controllers did not answer from it: dc01.corp.example:636.'
    vi.spyOn(api, 'post').mockImplementation((url) => {
      if (url === '/api/update/verify') {
        return Promise.resolve({
          data: {
            ok: true,
            upload_id: UPLOAD_ID,
            release_version: 'r1.1.1',
            edition: 'lite',
            warnings: [{ key: 'update.warnDirectoryFromMgmt', msg }, { key: 'x' }, 'junk'],
          },
        })
      }
      return Promise.reject(new Error(`unexpected post ${url}`))
    })
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.querySelector('[data-testid="update-warnings"]')).toBeNull()
    await click(buttonByText('Check signature'))
    const box = container.querySelector('[data-testid="update-warnings"]')
    expect(box).toBeTruthy()
    expect(box.textContent).toContain('192.0.2.10')
    expect(box.textContent).toContain('dc01.corp.example:636')
    expect(box.querySelectorAll('[data-testid="update-warning"]')).toHaveLength(1)
    expect(buttonByText('Install update').disabled).toBe(false)
    cleanup()
  })

  it('shows no warning box when the check has none', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({
      data: baseStatus({ upload: { upload_id: UPLOAD_ID, bytes: 10, members: 3 } }),
    })
    vi.spyOn(api, 'post').mockResolvedValue({
      data: { ok: true, upload_id: UPLOAD_ID, release_version: 'r1.1.1', edition: 'lite', warnings: [] },
    })
    const { container, cleanup } = renderPage()
    await settle()
    await click(buttonByText('Check signature'))
    expect(container.textContent).toContain('Nothing has been changed yet')
    expect(container.querySelector('[data-testid="update-warnings"]')).toBeNull()
    cleanup()
  })

  it('rolls back only after typed confirm', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({ data: baseStatus({ previous_version: 'r1.0.9', phase: 'done' }) })
    const post = vi.spyOn(api, 'post').mockResolvedValue({ data: { ok: true } })
    const { cleanup } = renderPage()
    await settle()
    await click(buttonByText('Roll back to r1.0.9'))
    const dialog = document.querySelector('.ksar-dialog')
    expect(dialog.textContent).toContain('Roll back to version r1.0.9?')
    await typeConfirm('rollback')
    await click([...document.querySelector('.ksar-dialog').querySelectorAll('button')].find((b) => b.textContent === 'Roll back'))
    expect(post).toHaveBeenCalledWith('/api/update/rollback', { confirm: true }, expect.anything())
    cleanup()
  })

  it('offers the kept slot with an honest unknown version, never "Roll back to ."', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({
      data: baseStatus({
        phase: 'failed',
        previous_kept: true,
        previous_version: null,
        task: {
          id: 't2',
          kind: 'rollback',
          title: { key: 'task.title.rollbackUnknown', params: {} },
          started_by: 'admin-ui',
          started_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
          ended_at: new Date().toISOString(),
          state: 'failed',
          now: { key: 'task.now.updateRestart', params: {} },
          steps: [{ name: { key: 'task.step.rollbackPick', params: {} }, state: 'failed' }],
          measure: null,
          leave: ['page_ok'],
          cancellable: false,
          error: { detail: 'restart failed', next: { key: 'update.rollbackOfferUnknown', params: {} }, log_path: 'x' },
        },
      }),
    })
    const post = vi.spyOn(api, 'post').mockResolvedValue({ data: { ok: true } })
    const { container, cleanup } = renderPage()
    await settle()
    const text = container.textContent
    expect(text).toContain('Kept for rollback: a version whose number could not be read.')
    expect(text).toContain('Roll back to the kept version (version number unknown)')
    expect(text).not.toMatch(/Roll back to \./)
    expect(text).not.toContain('No previous version is kept yet')
    await click(buttonByText('Roll back to the kept version'))
    expect(document.querySelector('.ksar-dialog').textContent).toContain(
      'Roll back to the kept version (version number unknown)?',
    )
    await typeConfirm('rollback')
    await click([...document.querySelector('.ksar-dialog').querySelectorAll('button')].find((b) => b.textContent === 'Roll back'))
    expect(post).toHaveBeenCalledWith('/api/update/rollback', { confirm: true }, expect.anything())
    cleanup()
  })

  it('names the kept version in the failed task offer and offers nothing without a kept slot', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({
      data: baseStatus({
        phase: 'failed',
        previous_kept: false,
        previous_version: null,
        task: {
          id: 't3',
          kind: 'update',
          title: { key: 'task.title.update', params: {} },
          started_by: 'admin-ui',
          started_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
          ended_at: new Date().toISOString(),
          state: 'failed',
          now: { key: 'task.now.updateHealth', params: {} },
          steps: [{ name: { key: 'task.step.updateHealth', params: {} }, state: 'failed' }],
          measure: null,
          leave: ['page_ok'],
          cancellable: false,
          error: {
            detail: 'health not green',
            next: { key: 'update.rollbackOffer', params: { previous_version: 'r1.0.9' } },
            log_path: 'x',
          },
        },
      }),
    })
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain('Roll back to r1.0.9.')
    expect(container.textContent).toContain('No previous version is kept yet')
    expect(container.querySelector('#update-rollback')).toBeNull()
    cleanup()
  })

  it('follows the host Long task and locks the buttons while it runs', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({
      data: baseStatus({
        phase: 'loading_images',
        previous_version: 'r1.0.9',
        upload: { upload_id: UPLOAD_ID, bytes: 10, members: 3 },
        task: {
          id: 't1',
          kind: 'update',
          title: { key: 'task.title.update', params: {} },
          started_by: 'console',
          started_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
          ended_at: null,
          state: 'running',
          now: { key: 'task.now.updateLoad', params: {} },
          steps: [
            { name: { key: 'task.step.updateRead', params: {} }, state: 'done' },
            { name: { key: 'task.step.updateVerify', params: {} }, state: 'done' },
            { name: { key: 'task.step.updateLoad', params: {} }, state: 'current' },
            { name: { key: 'task.step.updateRestart', params: {} }, state: 'pending' },
            { name: { key: 'task.step.updateHealth', params: {} }, state: 'pending' },
          ],
          measure: { unit: 'images', done: 2, total: 5 },
          leave: ['page_ok', 'no_power_off'],
          cancellable: false,
          error: null,
        },
      }),
    })
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.querySelector('[data-long-task-state="running"]')).not.toBeNull()
    expect(container.textContent).toContain('Install an update')
    expect(container.textContent).toContain('Load images')
    expect(container.textContent).toContain('Loading images')
    expect(buttonByText('Check signature').disabled).toBe(true)
    expect(buttonByText('Roll back to r1.0.9').disabled).toBe(true)
    expect(buttonByText('Choose update file').disabled).toBe(true)
    cleanup()
  })

  it('offers no upload when the host agent cannot answer', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({ data: baseStatus({ host_available: false }) })
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain('amastan update')
    expect(container.querySelector('input[type="file"]')).toBeNull()
    cleanup()
  })

  it('uses the HA copy without a zero-downtime claim on HA layouts', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({ data: baseStatus({ layout: 'ha' }) })
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain('if HA is healthy')
    expect(container.textContent).toContain('not a zero-downtime guarantee')
    cleanup()
  })

  it('sends a non-superadmin away without calling the API', async () => {
    authState.isSuperadmin = false
    const get = vi.spyOn(api, 'get')
    const { cleanup } = renderPage()
    await settle()
    expect(get).not.toHaveBeenCalled()
    cleanup()
  })

  it('has every Updates and task string in all eight locales', () => {
    const keys = [
      'update.pageTitle',
      'update.check',
      'update.install',
      'update.backupFirst',
      'update.phase.loadingImages',
      'nav2.updates',
      'task.title.update',
      'task.now.updateLoad',
      'task.step.updateHealth',
      'task.title.rollbackUnknown',
      'update.previousKeptUnknown',
      'update.rollbackOfferUnknown',
      'update.rollbackDialogTitleUnknown',
      'update.previousIsCurrent',
      'update.autoRolledBack',
      'update.autoRolledBackUnknown',
    ]
    for (const lng of ['en-US', 'fr-FR', 'ar-SA', 'de-DE', 'es-ES', 'ja-JP', 'pt-BR', 'zh-Hans']) {
      for (const k of keys) {
        expect(i18n.exists(k, { lng, fallbackLng: false }), `${lng} ${k}`).toBe(true)
      }
    }
  })

  it('offers no rollback to the version running now (W4-U rollback slots)', async () => {
    // After a rollback, previous/ records the installed version: the host says nothing to roll back.
    vi.spyOn(api, 'get').mockResolvedValue({
      data: baseStatus({
        phase: 'done',
        installed_release_version: 'r1.0.9',
        previous_kept: true,
        previous_version: 'r1.0.9',
        rollback_available: false,
      }),
    })
    const post = vi.spyOn(api, 'post')
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.querySelector('[data-testid="update-previous"]').textContent).toBe(
      'Kept for rollback: version r1.0.9, which is the version running now, so there is nothing to roll back to.',
    )
    expect(container.querySelector('#update-rollback')).toBeNull()
    expect(buttonByText('Roll back to')).toBeUndefined()
    expect(post).not.toHaveBeenCalled()
    cleanup()
  })

  it('an older host without rollback_available: same version offers nothing, another one is offered', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({
      data: baseStatus({ phase: 'done', installed_release_version: 'r1.1.0', previous_kept: true, previous_version: '1.1.0' }),
    })
    let page = renderPage()
    await settle()
    expect(page.container.querySelector('#update-rollback')).toBeNull()
    page.cleanup()
    vi.restoreAllMocks()
    vi.spyOn(api, 'get').mockResolvedValue({
      data: baseStatus({ phase: 'done', installed_release_version: 'r1.1.0', previous_kept: true, previous_version: 'r1.0.9' }),
    })
    page = renderPage()
    await settle()
    expect(buttonByText('Roll back to r1.0.9')).toBeTruthy()
    page.cleanup()
  })

  it('says the automatic rollback already brought the old version back', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({
      data: baseStatus({
        phase: 'failed',
        previous_kept: true,
        previous_version: 'r1.0.9',
        rollback_available: true,
        task: {
          id: 't4',
          kind: 'update',
          title: { key: 'task.title.update', params: {} },
          started_by: 'admin-ui',
          started_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
          ended_at: new Date().toISOString(),
          state: 'failed',
          now: { key: 'task.now.updateHealth', params: {} },
          steps: [{ name: { key: 'task.step.updateHealth', params: {} }, state: 'failed' }],
          measure: null,
          leave: ['page_ok'],
          cancellable: false,
          error: {
            detail: 'health not green within wait window; rolled back automatically',
            next: { key: 'update.autoRolledBack', params: { previous_version: 'r1.1.0' } },
            log_path: 'x',
          },
        },
      }),
    })
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain('already went back to version r1.1.0 by itself; there is nothing to roll back')
    expect(container.textContent).not.toContain('Roll back to r1.1.0')
    expect(buttonByText('Roll back to r1.0.9')).toBeTruthy()
    cleanup()
  })

  it('helpers: rollback offered only when it would change something', () => {
    expect(sameRelease('r1.0.9', '1.0.9')).toBe(true)
    expect(sameRelease('', '')).toBe(false)
    expect(rollbackOffered(baseStatus({ rollback_available: false }), true, 'r1.0.9')).toBe(false)
    expect(rollbackOffered(baseStatus({ rollback_available: true }), true, 'r1.1.0')).toBe(true)
    expect(rollbackOffered(baseStatus({ rollback_available: true }), false, 'r1.0.9')).toBe(false)
    expect(rollbackOffered(baseStatus(), true, 'r1.1.0')).toBe(false)
    expect(rollbackOffered(baseStatus(), true, 'r1.0.9')).toBe(true)
    expect(rollbackOffered(baseStatus(), true, '')).toBe(true)
  })

  it('helpers: running and single-node', () => {
    expect(isRunning(baseStatus())).toBe(false)
    expect(isRunning(baseStatus({ phase: 'health_wait' }))).toBe(true)
    expect(isRunning(baseStatus({ busy: true }))).toBe(true)
    expect(isRunning(baseStatus({ task: { state: 'running' } }))).toBe(true)
    expect(isRunning(baseStatus({ phase: 'done', task: { state: 'done' } }))).toBe(false)
    expect(isSingleNode('lite')).toBe(true)
    expect(isSingleNode('standard')).toBe(true)
    expect(isSingleNode(null)).toBe(true)
    expect(isSingleNode('ha')).toBe(false)
  })
})
