// @vitest-environment happy-dom
/**
 * W6F-LABA-SIGNIN — console side of three Lab A findings.
 *
 * LABA-04 / LABA-03 (S41, S42): during a short database or session-store outage Health and the bell
 * stay readable to an admin who was already signed in; the API marks those answers
 * ``read_only_since`` and, when they are the last good copy, ``stale_since``. The console must say so.
 * LABA-11 (S48): Health has a "directory" row (company directory reachability) in the console group.
 */
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import { groupHealthComponents } from '../lib/healthPlainGroups.js'
import { healthComponentLabel, healthRowNote } from '../lib/healthComponentLabel.js'
import { healthStaleNotice } from '../lib/healthStale.js'
import { summarizeServices } from '../lib/healthSummary.js'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const here = dirname(fileURLToPath(import.meta.url))
const pageSrc = readFileSync(join(here, 'HealthPage.jsx'), 'utf8')
const localesDir = join(here, '../../../i18n/locales')
const FULL = ['en-US', 'fr-FR', 'ar-SA']

function system(loc) {
  return JSON.parse(readFileSync(join(localesDir, loc, 'system.json'), 'utf8'))
}

const hoisted = vi.hoisted(() => ({ inbox: null }))

vi.mock('@/shared/lib/adminApi.js', () => ({
  getNotificationInbox: () => Promise.resolve(hoisted.inbox),
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ isAuthenticated: true, hydrated: true, roles: ['admin'], isAdmin: true, user: { roles: ['admin'] } }),
}))

vi.mock('@/app/shellSurfaceAccess.js', () => ({
  shellSurfaceAccess: () => ({ notificationBell: true }),
}))

describe('Health read-only / stale notice', () => {
  beforeEach(async () => {
    await i18n.changeLanguage('en-US')
  })

  it('is empty for a normal answer', () => {
    expect(healthStaleNotice({ checked_at: '2026-12-20T10:00:00Z', components: [] }, i18n.t.bind(i18n))).toBeNull()
  })

  it('names the time of the last full check when the answer is a kept copy', () => {
    const n = healthStaleNotice(
      { checked_at: '2026-12-20T10:00:00Z', stale_since: '2026-12-20T10:00:00Z', read_only_since: '2026-12-20T10:03:00Z' },
      i18n.t.bind(i18n),
    )
    expect(n).toBeTruthy()
    expect(n.title.toLowerCase()).toContain('read-only')
    const when = new Date('2026-12-20T10:00:00Z').toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    expect(n.body).toContain(when)
    expect(n.body.toLowerCase()).toMatch(/changes .*refused|cannot make changes|changes are not saved/)
  })

  it('says read-only even when the check itself is live (session store down)', () => {
    const n = healthStaleNotice({ checked_at: '2026-12-20T10:05:00Z', read_only_since: '2026-12-20T10:03:00Z' }, i18n.t.bind(i18n))
    expect(n).toBeTruthy()
    expect(n.title.toLowerCase()).toContain('read-only')
  })

  it('is wired into the Health page', () => {
    expect(pageSrc).toMatch(/healthStaleNotice\(/)
    expect(pageSrc).toMatch(/data-testid="health-read-only"/)
  })

  it('has hand-written copy in en, fr and ar', () => {
    for (const loc of FULL) {
      const hp = system(loc).healthPage || {}
      for (const k of ['readOnlyTitle', 'readOnlyBody', 'readOnlyStaleBody']) {
        expect(hp[k], `${loc} ${k}`).toBeTruthy()
      }
      if (loc !== 'en-US') expect(hp.readOnlyStaleBody).not.toBe(system('en-US').healthPage.readOnlyStaleBody)
    }
  })
})

describe('Bell during an outage', () => {
  let host
  let root

  beforeEach(async () => {
    await i18n.changeLanguage('en-US')
    host = document.createElement('div')
    document.body.appendChild(host)
    root = createRoot(host)
  })

  afterEach(() => {
    act(() => root.unmount())
    host.remove()
  })

  async function renderBell(inbox) {
    hoisted.inbox = inbox
    const { default: NotificationBell } = await import('../alerts/NotificationBell.jsx')
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    await act(async () => {
      root.render(
        <QueryClientProvider client={qc}>
          <MemoryRouter>
            <NotificationBell />
          </MemoryRouter>
        </QueryClientProvider>,
      )
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0))
    })
    return host.querySelector('button')
  }

  it('says "as of" the time of a kept copy', async () => {
    const btn = await renderBell({ items: [], counts: { critical: 1 }, stale_since: '2026-12-20T10:00:00Z' })
    const when = new Date('2026-12-20T10:00:00Z').toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    const label = btn.getAttribute('aria-label')
    expect(label).toContain(when)
    expect(label.toLowerCase()).toContain('as of')
  })

  it('says nothing extra for a live answer', async () => {
    const btn = await renderBell({ items: [], counts: { critical: 1 } })
    expect(btn.getAttribute('aria-label').toLowerCase()).not.toContain('as of')
  })

  it('has hand-written copy in en, fr and ar', () => {
    for (const loc of FULL) {
      expect(system(loc).notifications?.bellAsOf, loc).toMatch(/\{\{label\}\}/)
      expect(system(loc).notifications?.bellAsOf, loc).toMatch(/\{\{when\}\}/)
    }
  })
})

describe('Health "directory" row (LABA-11)', () => {
  beforeEach(async () => {
    await i18n.changeLanguage('en-US')
  })

  it('sits with sign-in in the console group', () => {
    const groups = groupHealthComponents({
      components: [
        { id: 'keycloak', status: 'healthy' },
        { id: 'directory', status: 'unhealthy' },
      ],
    })
    const console = groups.find((g) => g.id === 'console')
    expect(console.rows.map((c) => c.id)).toContain('directory')
  })

  it('counts in "Admin login & directory" on the service summary, not "Other"', () => {
    const rows = summarizeServices({
      components: [
        { id: 'keycloak', status: 'healthy' },
        { id: 'directory', status: 'unhealthy' },
      ],
    })
    const login = rows.find((r) => r.id === 'login')
    expect(login.parts.map((p) => p.name)).toContain('directory')
    expect(login.tone).not.toBe('ok')
    expect(rows.find((r) => r.id === 'other')).toBeUndefined()
  })

  it('has a plain label and an unhealthy note in en, fr and ar', () => {
    for (const loc of FULL) {
      const hp = system(loc).healthPage || {}
      expect(hp.components?.directory, loc).toBeTruthy()
      expect(hp.directoryUnreachable, loc).toBeTruthy()
    }
    expect(healthComponentLabel('directory', 'healthy', i18n.t.bind(i18n)).toLowerCase()).toContain('directory')
    const note = healthRowNote({ id: 'directory', status: 'unhealthy' }, i18n.t.bind(i18n))
    expect(note).toBeTruthy()
    expect(note.toLowerCase()).toContain('local appliance account')
  })
})

describe('people.json sign-in notice (LABA-09)', () => {
  it('no console language still says the identity service is starting', () => {
    for (const loc of ['en-US', 'fr-FR', 'ar-SA', 'de-DE', 'es-ES', 'ja-JP', 'pt-BR', 'zh-Hans']) {
      const signIn = JSON.parse(readFileSync(join(localesDir, loc, 'people.json'), 'utf8')).signIn || {}
      expect(signIn.identityStartingTitle, loc).toBeUndefined()
      expect(signIn.identityStartingBody, loc).toBeUndefined()
    }
  })

  it('says "not answering" by hand in en, fr and ar', () => {
    const want = { 'en-US': 'not answering', 'fr-FR': 'ne répond pas', 'ar-SA': 'لا يستجيب' }
    for (const [loc, words] of Object.entries(want)) {
      const signIn = JSON.parse(readFileSync(join(localesDir, loc, 'people.json'), 'utf8')).signIn || {}
      expect(signIn.identityNotAnsweringTitle, loc).toContain(words)
      expect(signIn.identityNotAnsweringBody, loc).toBeTruthy()
      expect(signIn.invalidCodeClock, loc).toBeTruthy()
    }
  })
})
