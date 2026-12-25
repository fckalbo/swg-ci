// @vitest-environment happy-dom
// W11 s3 round 6c: since round 6, GET /admin/directory/sync-policy can answer 503 directory_policy_unreadable.
// The import panel then says so, never shows the empty selection (or default switches) as the saved one, and
// keeps Save and Sync off from first render until the saved selection has loaded (CTO, UPDATE 2: an empty Save
// once Mongo is back would wipe the saved policy). CTO option (A): the 503 text and the notice read W8's keys by
// name (people: identity.import.errors.policyUnreadable / .unreadableNotice; A2: W8's block is in people.json on
// this branch too). Without those keys they fall back to the API's detail.message (then formatApiError) and to
// UNREADABLE_NOTICE_DEFAULT. Any other read failure shows formatApiError. An OU-tree failure alone renders as before.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import { getDirectoryOus, getDirectorySyncPolicy, postDirectorySync, putDirectorySyncPolicy } from '@/shared/lib/adminApi.js'
import { formatApiError } from '@/shared/lib/formatApiError.js'
import ImportPanel, { UNREADABLE_NOTICE_DEFAULT } from './ImportPanel.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

vi.mock('@/shared/lib/adminApi.js', () => ({
  getDirectoryOus: vi.fn(),
  getDirectorySyncPolicy: vi.fn(),
  getDirectorySyncStatus: vi.fn(async () => ({ in_progress: false })),
  postDirectorySync: vi.fn(async () => ({ users_imported: 0, computers_imported: 0 })),
  putDirectorySyncPolicy: vi.fn(async (payload) => payload),
}))

const STAFF = 'OU=Staff,DC=corp,DC=example'
const SALES = 'OU=Sales,DC=corp,DC=example'
const TREE = {
  items: [
    { dn: STAFF, name: 'Staff', user_count: 2, computer_count: 1 },
    { dn: SALES, name: 'Sales', user_count: 3, computer_count: 0 },
  ],
}
const SAVED = { selected_ou_dns: [STAFF], include_users: true, include_computers: false, include_groups: true }

/** An axios error as the sidecar answers it (round 6, ``policy_unreadable_error``). */
function httpError(status, detail) {
  const err = new Error(`Request failed with status code ${status}`)
  err.response = { status, data: { detail } }
  return err
}

const UNREADABLE_MESSAGE =
  'The directory sync settings could not be read from the database. Check the database on Service status, then try again.'
const UNREADABLE = httpError(503, { code: 'directory_policy_unreadable', message: UNREADABLE_MESSAGE })
// W8's exact English for identity.import.errors.unreadableNotice (W8's drift test compares it with its en locale).
const NOTICE_EN =
  'The saved directory sync settings could not be read from the database, so they are not shown here and cannot be changed. Check the database on Service status, then reload this page.'

async function settle() {
  await act(async () => {
    await new Promise((r) => setTimeout(r, 30))
  })
}

async function renderPanel() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <ImportPanel />
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  await settle()
  return { container, qc, cleanup: () => { root.unmount(); container.remove() } }
}

function button(container, label) {
  const found = [...container.querySelectorAll('button')].find((b) => (b.textContent || '').trim() === label)
  expect(found, `${label} button`).toBeTruthy()
  return found
}

async function press(el) {
  await act(async () => {
    el.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }))
    await new Promise((r) => setTimeout(r, 30))
  })
}

function errorStates(container) {
  return [...container.querySelectorAll('[data-kind="error"]')]
}

/** What a reader would take for the saved selection: the "N OU selected" line, and boxes or switches to flip. */
function selectionOnScreen(container) {
  return {
    countLine: /OU selected/.test(container.textContent || ''),
    editableBoxes: container.querySelectorAll('input[type="checkbox"]:not(:disabled)').length,
    editableSwitches: container.querySelectorAll('[role="switch"]:not(:disabled)').length,
  }
}

describe('Directory import: the saved selection cannot be read (W11 s3 round 6c)', () => {
  beforeEach(() => {
    vi.mocked(getDirectoryOus).mockReset().mockResolvedValue(TREE)
    vi.mocked(getDirectorySyncPolicy).mockReset()
    vi.mocked(putDirectorySyncPolicy).mockClear()
    vi.mocked(postDirectorySync).mockClear()
  })
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('(a) shows the named error state, with the API message and the notice', async () => {
    vi.mocked(getDirectorySyncPolicy).mockRejectedValue(UNREADABLE)
    const { container, cleanup } = await renderPanel()
    const states = errorStates(container)
    expect(states).toHaveLength(1)
    expect(states[0].getAttribute('role')).toBe('alert')
    // An existing people key, and not the OU-tree one: the OUs did load; the saved selection did not.
    expect(states[0].querySelector('h2').textContent).toBe(i18n.t('identity.ldap.loadFailed', { ns: 'people' }))
    expect(states[0].querySelector('p').textContent).toBe(UNREADABLE_MESSAGE)
    expect(UNREADABLE_NOTICE_DEFAULT).toBe(NOTICE_EN) // byte for byte
    expect(container.textContent).toContain(NOTICE_EN)
    cleanup()
  })

  it('(b) keeps Save and Sync disabled', async () => {
    vi.mocked(getDirectorySyncPolicy).mockRejectedValue(UNREADABLE)
    const { container, cleanup } = await renderPanel()
    expect(button(container, 'Save selection').disabled).toBe(true)
    expect(button(container, 'Sync now').disabled).toBe(true)
    cleanup()
  })

  it('(c) never presents the empty selection as the saved state', async () => {
    // A reader trusts the "N OU selected" line and the state of the boxes and switches as what is saved, and
    // would flip them to edit it. None of them is on screen (or can be used) while the selection is unknown.
    vi.mocked(getDirectorySyncPolicy).mockRejectedValue(UNREADABLE)
    const { container, cleanup } = await renderPanel()
    expect(selectionOnScreen(container)).toEqual({ countLine: false, editableBoxes: 0, editableSwitches: 0 })
    expect(container.querySelector(`[id="ou-${STAFF}"]`)).toBeNull()
    cleanup()
  })

  it('(d) a later read of the saved selection hydrates it and turns Save and Sync back on', async () => {
    vi.mocked(getDirectorySyncPolicy).mockRejectedValueOnce(UNREADABLE).mockResolvedValue(SAVED)
    const { container, qc, cleanup } = await renderPanel()
    expect(button(container, 'Save selection').disabled).toBe(true)
    await act(async () => {
      await qc.refetchQueries({ queryKey: ['admin', 'directory', 'sync-policy'] })
    })
    await settle()
    expect(errorStates(container)).toHaveLength(0)
    expect(container.querySelector(`[id="ou-${STAFF}"]`).checked).toBe(true)
    expect(container.querySelector(`[id="ou-${SALES}"]`).checked).toBe(false)
    expect(container.textContent).toContain('1 OU selected')
    expect(container.querySelector('#inc-users').getAttribute('aria-checked')).toBe('true')
    expect(container.querySelector('#inc-pcs').getAttribute('aria-checked')).toBe('false')
    expect(container.querySelector('#inc-groups').getAttribute('aria-checked')).toBe('true')
    expect(button(container, 'Save selection').disabled).toBe(false)
    expect(button(container, 'Sync now').disabled).toBe(false)
    cleanup()
  })

  it('(f) Save cannot send while the policy read is in error, even on a click', async () => {
    vi.mocked(getDirectorySyncPolicy).mockRejectedValue(UNREADABLE)
    const { container, cleanup } = await renderPanel()
    await press(button(container, 'Save selection'))
    expect(putDirectorySyncPolicy).not.toHaveBeenCalled()
    cleanup()
  })

  it('(g) Sync cannot send while the policy read is in error, even after ticking an OU', async () => {
    vi.mocked(getDirectorySyncPolicy).mockRejectedValue(UNREADABLE)
    const { container, cleanup } = await renderPanel()
    const box = container.querySelector(`[id="ou-${STAFF}"]`)
    if (box && !box.disabled) await press(box) // what an admin would do before Sync
    await press(button(container, 'Sync now'))
    expect(postDirectorySync).not.toHaveBeenCalled()
    expect(putDirectorySyncPolicy).not.toHaveBeenCalled()
    cleanup()
  })

  it('(h) from first render, nothing can be sent before the policy has loaded', async () => {
    vi.mocked(getDirectorySyncPolicy).mockReturnValue(new Promise(() => {})) // never answers
    const { container, cleanup } = await renderPanel()
    for (const b of container.querySelectorAll('button')) await press(b)
    expect(putDirectorySyncPolicy).not.toHaveBeenCalled()
    expect(postDirectorySync).not.toHaveBeenCalled()
    expect(selectionOnScreen(container)).toEqual({ countLine: false, editableBoxes: 0, editableSwitches: 0 })
    cleanup()
  })

  it('(i) any other failure of the read shows formatApiError, no notice, and still nothing can be sent', async () => {
    const other = httpError(500, 'Internal Server Error')
    vi.mocked(getDirectorySyncPolicy).mockRejectedValue(other)
    const { container, cleanup } = await renderPanel()
    const [state] = errorStates(container)
    expect(state.querySelector('p').textContent).toBe(formatApiError(other))
    expect(container.textContent).not.toContain(NOTICE_EN)
    expect(selectionOnScreen(container)).toEqual({ countLine: false, editableBoxes: 0, editableSwitches: 0 })
    await press(button(container, 'Save selection'))
    await press(button(container, 'Sync now'))
    expect(putDirectorySyncPolicy).not.toHaveBeenCalled()
    expect(postDirectorySync).not.toHaveBeenCalled()
    cleanup()
  })

  it('(j) a 503 directory_policy_unreadable without a message still shows the named text and the notice', async () => {
    const bare = httpError(503, { code: 'directory_policy_unreadable' })
    vi.mocked(getDirectorySyncPolicy).mockRejectedValue(bare)
    const { container, cleanup } = await renderPanel()
    const [state] = errorStates(container)
    expect(state.querySelector('p').textContent).toBe(UNREADABLE_MESSAGE) // W8's English equals the API's message
    expect(container.textContent).toContain(NOTICE_EN)
    cleanup()
  })

  it('(k) a read that turns unreadable after a good load hides the selection and stops Save and Sync', async () => {
    vi.mocked(getDirectorySyncPolicy).mockResolvedValueOnce(SAVED).mockRejectedValue(UNREADABLE)
    const { container, qc, cleanup } = await renderPanel()
    expect(button(container, 'Sync now').disabled).toBe(false)
    await act(async () => {
      await qc.refetchQueries({ queryKey: ['admin', 'directory', 'sync-policy'] })
    })
    await settle()
    expect(errorStates(container)).toHaveLength(1)
    expect(container.textContent).toContain(NOTICE_EN)
    expect(selectionOnScreen(container)).toEqual({ countLine: false, editableBoxes: 0, editableSwitches: 0 })
    await press(button(container, 'Save selection'))
    await press(button(container, 'Sync now'))
    expect(putDirectorySyncPolicy).not.toHaveBeenCalled()
    expect(postDirectorySync).not.toHaveBeenCalled()
    cleanup()
  })

  it('(e) pin: an OU-tree failure alone renders as before', async () => {
    const ouError = httpError(502, 'Could not list organizational units from the directory.')
    vi.mocked(getDirectoryOus).mockReset().mockRejectedValue(ouError)
    vi.mocked(getDirectorySyncPolicy).mockResolvedValue(SAVED)
    const { container, cleanup } = await renderPanel()
    const states = errorStates(container)
    expect(states).toHaveLength(1)
    expect(states[0].querySelector('h2').textContent).toBe('Could not load organizational units')
    expect(states[0].textContent).toContain(formatApiError(ouError))
    expect(container.textContent).toContain('1 OU selected')
    expect(container.querySelector('#inc-pcs').getAttribute('aria-checked')).toBe('false')
    expect(button(container, 'Save selection').disabled).toBe(false)
    expect(button(container, 'Sync now').disabled).toBe(false)
    expect(container.textContent).not.toContain(NOTICE_EN)
    cleanup()
  })
})

// Which keys the texts come from, and what they fall back to without them: the people namespace's
// identity.import.errors block is swapped for marker texts, or removed, for one test and then put back.
// This does not assert W8's translations.
describe('Directory import: the unreadable texts read W8 keys by name (W11 s3 round 6c)', () => {
  let restore = () => {}
  function setErrorsBlock(value) {
    const imp = i18n.store.data[i18n.language].people.identity.import
    const before = imp.errors
    if (value === undefined) delete imp.errors
    else imp.errors = value
    restore = () => {
      if (before === undefined) delete imp.errors
      else imp.errors = before
    }
  }
  beforeEach(() => {
    vi.mocked(getDirectoryOus).mockReset().mockResolvedValue(TREE)
    vi.mocked(getDirectorySyncPolicy).mockReset().mockRejectedValue(UNREADABLE)
  })
  afterEach(() => {
    restore()
    restore = () => {}
    document.body.innerHTML = ''
  })

  it('(l) the 503 text is identity.import.errors.policyUnreadable and the notice identity.import.errors.unreadableNotice', async () => {
    setErrorsBlock({ policyUnreadable: 'KEY:policyUnreadable', unreadableNotice: 'KEY:unreadableNotice' })
    const { container, cleanup } = await renderPanel()
    const [state] = errorStates(container)
    expect(state.querySelector('p').textContent).toBe('KEY:policyUnreadable')
    expect(container.textContent).toContain('KEY:unreadableNotice')
    expect(container.textContent).not.toContain(UNREADABLE_MESSAGE)
    cleanup()
  })

  it('(m) without those keys: the API message, then formatApiError, and UNREADABLE_NOTICE_DEFAULT', async () => {
    setErrorsBlock(undefined)
    const withMessage = await renderPanel()
    expect(errorStates(withMessage.container)[0].querySelector('p').textContent).toBe(UNREADABLE_MESSAGE)
    expect(withMessage.container.textContent).toContain(UNREADABLE_NOTICE_DEFAULT)
    withMessage.cleanup()
    const bare = httpError(503, { code: 'directory_policy_unreadable' })
    vi.mocked(getDirectorySyncPolicy).mockReset().mockRejectedValue(bare)
    const noMessage = await renderPanel()
    expect(errorStates(noMessage.container)[0].querySelector('p').textContent).toBe(formatApiError(bare))
    noMessage.cleanup()
  })
})
