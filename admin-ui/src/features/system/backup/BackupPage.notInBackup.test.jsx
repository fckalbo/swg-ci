// @vitest-environment happy-dom
// RULING (CTO) ROW 16 NOTICE PLACE: the Backup page names what a configuration backup does not hold, before and
// after a restore, with the ids W9's restore answer lists in `not_in_backup` (sidecar/app/backup_api.py, W9).
// The line never says the items were restored or lost: a restore leaves them as they are on the appliance.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import i18n from '@/i18n/index.js'
import en from '@/i18n/locales/en-US/system.json'
import fr from '@/i18n/locales/fr-FR/system.json'
import ar from '@/i18n/locales/ar-SA/system.json'
import BackupPage from './BackupPage.jsx'
import { NOT_IN_BACKUP_IDS } from './notInBackup.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import { api } from '@/shared/lib/api.js'

const authState = { isAdmin: true, isSuperadmin: true, isAuditReader: true }

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => authState,
}))

// W9's `not_in_backup`, in its order (W9 lead, 25 Dec: "The ids won't change").
const W9_IDS = ['identity_rules', 'siem_destination', 'pagerduty_key', 'metrics_push_destinations', 'chat_channels']
const EN_LABELS = [
  'Person and group web rules',
  'SIEM destination',
  'PagerDuty key',
  'Metrics push destinations',
  'Chat channels',
]
const FILE = 'swg-backup-20261225T120000Z-lab.json.gz'
const W9_NOTICE =
  'Configuration backups do not hold person and group web rules, or the SIEM destination, PagerDuty key, metrics ' +
  'push destinations and chat channels. This restore left them as they are on this appliance.'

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
            <BackupPage />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return container
}

async function settle(ms = 30) {
  await act(async () => {
    await new Promise((r) => setTimeout(r, ms))
  })
}

function mockList() {
  vi.spyOn(api, 'get').mockImplementation((url) => {
    if (url === '/api/backups') {
      return Promise.resolve({
        data: { backups: [{ filename: FILE, created_at: '2026-12-25T12:00:00Z', counts: { whitelist: 1 } }] },
      })
    }
    return Promise.reject(new Error(`unexpected get ${url}`))
  })
}

function notInBackupBox() {
  return document.body.querySelector('[data-testid="backup-not-in-backup"]')
}

function itemsShown() {
  return [...(notInBackupBox()?.querySelectorAll('li') ?? [])].map((li) => li.textContent.trim())
}

async function restoreWith(data) {
  const post = vi.spyOn(api, 'post').mockImplementation((url) => {
    if (url === '/api/backup/verify') return Promise.resolve({ data: { ok: true } })
    if (url === '/api/backup/restore') return Promise.resolve({ data })
    return Promise.reject(new Error(`unexpected post ${url}`))
  })
  const restoreBtn = [...document.body.querySelectorAll('button')].find((b) => b.textContent?.trim() === 'Restore')
  expect(restoreBtn).toBeTruthy()
  await act(async () => restoreBtn.click())
  await settle(20)
  const input = document.body.querySelector('input[id$="confirm"]')
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set
  act(() => {
    setter.call(input, 'replace')
    input.dispatchEvent(new Event('input', { bubbles: true }))
  })
  await settle(0)
  const confirm = [...document.body.querySelectorAll('button')].find(
    (b) => /Confirm restore/i.test(b.textContent || '') && !b.disabled,
  )
  expect(confirm).toBeTruthy()
  await act(async () => {
    confirm.click()
    await new Promise((r) => setTimeout(r, 50))
  })
  return post
}

describe('Backup page: what a configuration backup does not hold (row 16)', () => {
  afterEach(async () => {
    vi.restoreAllMocks()
    document.body.innerHTML = ''
    await i18n.changeLanguage('en-US')
  })

  it('uses W9’s not_in_backup ids, in W9’s order', () => {
    expect(NOT_IN_BACKUP_IDS).toEqual(W9_IDS)
  })

  it('shows the line and the five items before any restore', async () => {
    mockList()
    renderPage()
    await settle()
    const box = notInBackupBox()
    expect(box).toBeTruthy()
    expect(box.textContent).toContain('What a backup does not hold')
    expect(box.textContent).toContain('A restore leaves these as they are on this appliance.')
    expect(itemsShown()).toEqual(EN_LABELS)
  })

  it('still shows the same line after a restore', async () => {
    mockList()
    renderPage()
    await settle()
    const post = await restoreWith({ status: 'restored', filename: FILE, warnings: [W9_NOTICE], not_in_backup: W9_IDS })
    expect(post.mock.calls.filter((c) => c[0] === '/api/backup/restore')).toHaveLength(1)
    expect(itemsShown()).toEqual(EN_LABELS)
    expect(notInBackupBox().textContent).toContain('A restore leaves these as they are on this appliance.')
  })

  it.each([
    ['fr-FR', fr],
    ['ar-SA', ar],
  ])('shows the line in %s, in the same order', async (lng, bundle) => {
    await i18n.changeLanguage(lng)
    mockList()
    renderPage()
    await settle()
    const n = bundle.backup.notInBackup
    expect(notInBackupBox().textContent).toContain(n.title)
    expect(itemsShown()).toEqual(W9_IDS.map((id) => n.items[id]))
  })
})

describe('Backup page not-in-backup strings (en, fr, ar)', () => {
  const bundles = { 'en-US': en, 'fr-FR': fr, 'ar-SA': ar }

  it.each(Object.keys(bundles))('%s has a title, a body and one label per id', (lng) => {
    const n = bundles[lng].backup?.notInBackup
    expect(n, lng).toBeTruthy()
    expect(typeof n.title).toBe('string')
    expect(typeof n.body).toBe('string')
    expect(Object.keys(n.items).sort()).toEqual([...W9_IDS].sort())
    for (const id of W9_IDS) expect(n.items[id].trim().length, `${lng} ${id}`).toBeGreaterThan(0)
  })

  it('uses W11’s and W9’s English labels', () => {
    expect(W9_IDS.map((id) => en.backup.notInBackup.items[id])).toEqual(EN_LABELS)
  })

  // The items stay as they are on the box: never "restored", never "lost" (CTO requirement).
  const banned = {
    'en-US': /\b(restored|lost|deleted|erased|removed)\b/i,
    'fr-FR': /(restauré|perdu|supprimé|effacé)/i,
    'ar-SA': /(استُعيد|استعيدت|المستعادة|مستعاد|فُقد|فقدت|ضاع|حُذف|حذفت|مُسح)/,
  }
  it.each(Object.keys(bundles))('%s never says the items were restored or lost', (lng) => {
    const n = bundles[lng].backup.notInBackup
    for (const text of [n.title, n.body, ...Object.values(n.items)]) {
      expect(text, `${lng}: ${text}`).not.toMatch(banned[lng])
    }
  })
})

// RULING (CTO) ROW 16 CROSSED MESSAGES: the restore result shows every warning, not only warnings[0]. W9's answer puts
// a real problem first and its fixed not-in-backup notice last.
describe('Backup page: every restore warning shows', () => {
  afterEach(async () => {
    vi.restoreAllMocks()
    document.body.innerHTML = ''
    await i18n.changeLanguage('en-US')
  })

  const PROBLEM = 'Some admin audit rows were not restored: the audit store did not answer.'

  function warningsShown() {
    const box = document.body.querySelector('[data-testid="backup-restore-warnings"]')
    return [...(box?.querySelectorAll('li') ?? [])].map((li) => li.textContent.trim())
  }

  it('lists the second warning too, in the answer’s order', async () => {
    mockList()
    renderPage()
    await settle()
    await restoreWith({ status: 'restored', filename: FILE, warnings: [PROBLEM, W9_NOTICE], not_in_backup: W9_IDS })
    expect(warningsShown()).toEqual([PROBLEM, W9_NOTICE])
    expect(document.body.querySelector('[data-testid="backup-restore-warnings"]').textContent).toContain(
      en.backup.restoreWarningsTitle,
    )
  })

  it('shows no warning list when the answer has none', async () => {
    mockList()
    renderPage()
    await settle()
    await restoreWith({ status: 'restored', filename: FILE, warnings: [] })
    expect(document.body.querySelector('[data-testid="backup-restore-warnings"]')).toBeNull()
  })

  it('has the warning-list title in en, fr and ar', () => {
    for (const b of [en, fr, ar]) expect(typeof b.backup.restoreWarningsTitle).toBe('string')
    expect(fr.backup.restoreWarningsTitle).not.toEqual(en.backup.restoreWarningsTitle)
    expect(ar.backup.restoreWarningsTitle).not.toEqual(en.backup.restoreWarningsTitle)
  })
})

// W8 ROW 16 BACKUP LINE (CTO): the two Arabic Backup strings read as an action and a result.
describe('Backup page Arabic restore labels', () => {
  it('reads «استعادة» on the button and «تمت الاستعادة» after a restore', () => {
    expect(ar.backup.restore).toBe('استعادة')
    expect(ar.backup.restored).toBe('تمت الاستعادة')
  })
})

// W8-RESTORE-PROBLEM-TONE (CTO, P2): a real restore problem must not sit in an info list under a plain "Restored".
// realCount = warnings.length − (the answer has not_in_backup ? 1 : 0); W9 pins the fixed notice as the last entry.
describe('Backup page: a real restore problem keeps the warning tone', () => {
  afterEach(async () => {
    vi.restoreAllMocks()
    document.body.innerHTML = ''
    await i18n.changeLanguage('en-US')
  })

  const PROBLEM = 'The AI policy was not restored: its store did not answer.'

  function listTone() {
    return document.body.querySelector('[data-testid="backup-restore-warnings"] [data-tone]')?.getAttribute('data-tone')
  }

  async function restoreAnswer(data) {
    mockList()
    renderPage()
    await settle()
    await restoreWith({ status: 'restored', filename: FILE, ...data })
  }

  it('the fixed notice alone: info tone and "Restored"', async () => {
    await restoreAnswer({ warnings: [W9_NOTICE], not_in_backup: W9_IDS })
    expect(listTone()).toBe('info')
    expect(document.body.textContent).toContain(en.backup.restored)
    expect(document.body.textContent).not.toContain(en.backup.restoredWithProblems)
  })

  it('the fixed notice and one problem: warning tone and the problems toast', async () => {
    await restoreAnswer({ warnings: [PROBLEM, W9_NOTICE], not_in_backup: W9_IDS })
    expect(listTone()).toBe('warning')
    expect(document.body.textContent).toContain('Restored, with problems: read the notes below.')
  })

  it('no not_in_backup and one warning: warning tone and the problems toast', async () => {
    await restoreAnswer({ warnings: [PROBLEM] })
    expect(listTone()).toBe('warning')
    expect(document.body.textContent).toContain(en.backup.restoredWithProblems)
  })

  it('has the problems toast in en, fr and ar (ar as the CTO gave it)', () => {
    expect(en.backup.restoredWithProblems).toBe('Restored, with problems: read the notes below.')
    expect(typeof fr.backup.restoredWithProblems).toBe('string')
    expect(fr.backup.restoredWithProblems).not.toEqual(en.backup.restoredWithProblems)
    expect(ar.backup.restoredWithProblems).toBe('تمت الاستعادة مع مشكلات: اقرأ الملاحظات أدناه.')
  })
})

// #373 review (CTO, 26 Dec): P2 the lists sat inside Notice's <p> (invalid HTML, React warns); P3 pin the edge cases.
describe('Backup page lists: valid HTML and the review edge cases', () => {
  afterEach(async () => {
    vi.restoreAllMocks()
    document.body.innerHTML = ''
    await i18n.changeLanguage('en-US')
  })

  const PROBLEM = 'The AI policy was not restored: its store did not answer.'
  const NESTING = /cannot be a descendant of|cannot contain a nested|validateDOMNesting/i

  function listTone() {
    return document.body.querySelector('[data-testid="backup-restore-warnings"] [data-tone]')?.getAttribute('data-tone')
  }

  async function restoreAnswer(data) {
    mockList()
    renderPage()
    await settle()
    await restoreWith({ status: 'restored', filename: FILE, ...data })
  }

  it('puts no list inside a paragraph, and React logs no nesting warning, before or after a restore', async () => {
    const errors = vi.spyOn(console, 'error')
    await restoreAnswer({ warnings: [PROBLEM, W9_NOTICE], not_in_backup: W9_IDS })
    expect(document.body.querySelectorAll('p ul, p li').length).toBe(0)
    const nesting = errors.mock.calls.map((c) => c.map(String).join(' ')).filter((m) => NESTING.test(m))
    expect(nesting).toEqual([])
    // Both lists are still under their test ids.
    expect(itemsShown()).toEqual(EN_LABELS)
    expect(document.body.querySelectorAll('[data-testid="backup-restore-warnings"] li').length).toBe(2)
  })

  it('an empty not_in_backup counts every warning as a problem', async () => {
    await restoreAnswer({ warnings: [PROBLEM], not_in_backup: [] })
    expect(listTone()).toBe('warning')
    expect(document.body.textContent).toContain(en.backup.restoredWithProblems)
  })

  it.each([null, 'identity_rules', { identity_rules: true }])(
    'a not_in_backup that is not a list (%j) counts every warning as a problem',
    async (bad) => {
      await restoreAnswer({ warnings: [PROBLEM], not_in_backup: bad })
      expect(listTone()).toBe('warning')
      expect(document.body.textContent).toContain(en.backup.restoredWithProblems)
    },
  )

  it('opening the next restore clears the notes list', async () => {
    await restoreAnswer({ warnings: [PROBLEM, W9_NOTICE], not_in_backup: W9_IDS })
    expect(document.body.querySelector('[data-testid="backup-restore-warnings"]')).not.toBeNull()
    const restoreBtn = [...document.body.querySelectorAll('button')].find((b) => b.textContent?.trim() === 'Restore')
    await act(async () => restoreBtn.click())
    await settle(20)
    expect(document.body.querySelector('[data-testid="backup-restore-warnings"]')).toBeNull()
  })

  // Contract with W9 (#374 merges with #373): when not_in_backup is sent, the fixed notice is the last warning.
  // An answer that breaks it (not_in_backup sent, the notice left out) reads its one warning as the notice. This
  // pins that known limit so a change to it is seen; W9's tests pin the notice-last side.
  it('contract break: not_in_backup sent but the notice left out reads the one warning as the notice', async () => {
    await restoreAnswer({ warnings: [PROBLEM], not_in_backup: W9_IDS })
    expect(listTone()).toBe('info')
    expect(document.body.querySelectorAll('[data-testid="backup-restore-warnings"] li').length).toBe(1)
  })
})
