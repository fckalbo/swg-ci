// @vitest-environment happy-dom
// W9 Goblin hold bell (RULINGS (CTO) W9 GOBLIN HOLD DESIGN NOTE): the safe browser page (the RBI page
// routed at /investigate/safe-browser) names a recorded Goblin hold in its "unavailable" box, as a hold
// that was recorded, then the steps; only while the remote browser is down and the API carries the cause.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import SafeBrowserPage from './SafeBrowserPage.jsx'
import * as adminApi from '@/shared/lib/adminApi.js'
import enReports from '@/i18n/locales/en-US/reports.json'
import frReports from '@/i18n/locales/fr-FR/reports.json'
import arReports from '@/i18n/locales/ar-SA/reports.json'

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ isAdmin: true, canSafeBrowserRead: true }),
}))

vi.mock('@/components/ksar/ToastProvider.jsx', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, useToast: () => vi.fn() }
})

// FINDING W9-HOLD-STEPS-NO-SHELL / RULING 1: a shipped box gives the customer no shell. The page's
// customer text names no docker, systemctl or journalctl and no stack (pile); the commands come only
// after the plain support label (tty1 menu 4 is "Support access").

const SINCE = '2026-12-25T09:41:07Z'
const STEPS =
  'restart the appliance; the start then makes the session bridge again. If safe browsing is still off after the restart, contact Amastan support'
const SUPPORT =
  'stop the containers that use it (docker stop goblin-sess-7f3a), then restart the services (systemctl restart amastan-stack)'
const HOLD = { reason: 'bridge_in_use', since: SINCE, admin_steps: STEPS, support_steps: SUPPORT, own_stop: 'stopped' }
const SUPPORT_LABEL = 'For Amastan support (support access, console menu 4): '
const SHELL = /docker|systemctl|journalctl|\bstack\b|\bpile\b/i
const HOLD_KEYS = ['downHoldRecorded', 'downHoldSteps', 'holdStopFailedTitle', 'holdStopFailed', 'holdStopFailedSteps']

/** The shell words in the page come only after the support label, and the commands follow it. */
function commandsOnlyUnderTheLabel(text, label) {
  const at = text.indexOf(label)
  expect(at).toBeGreaterThanOrEqual(0)
  expect(text.indexOf(label, at + 1)).toBe(-1)
  for (const word of ['docker', 'systemctl', 'journalctl']) {
    const first = text.indexOf(word)
    if (first >= 0) expect(first).toBeGreaterThan(at)
  }
  expect(text.slice(at + label.length)).toContain(SUPPORT)
}
const DOWN = { available: false, error: 'rbi_unavailable', engine: 'goblin', max_sessions: 2, active: 0, remaining: 2 }
const UP = { available: true, engine: 'goblin', max_sessions: 2, active: 0, remaining: 2 }
// RULING (CTO) W9 HOLD-BELL OWN_STOP: exactly these say the old safe browser may still run, even while it answers.
const ALARM = ['stop_failed', 'list_failed', 'project_unknown']
const STOP_FAILED = 'but the old safe browser could not be stopped and may still be running'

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
            <SafeBrowserPage />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return {
    container,
    cleanup: () => root.unmount(),
    async flush() {
      await act(async () => {
        await new Promise((r) => setTimeout(r, 0))
      })
    },
  }
}

async function textFor(status) {
  vi.spyOn(adminApi, 'getRbiStatus').mockResolvedValue(status)
  vi.spyOn(adminApi, 'getRbiSessions').mockResolvedValue({ sessions: [] })
  const page = renderPage()
  await page.flush()
  await page.flush()
  const text = page.container.textContent
  page.cleanup()
  return text
}

describe('SafeBrowserPage: a recorded Goblin hold', () => {
  afterEach(async () => {
    document.body.innerHTML = ''
    vi.restoreAllMocks()
    await i18n.changeLanguage('en-US')
  })

  it('names the recorded hold, then the steps, in the unavailable box', async () => {
    const text = await textFor({ ...DOWN, cause: 'goblin_hold_recorded', hold: HOLD })
    expect(text).toContain(i18n.t('safeBrowser.downTitle'))
    expect(text).toContain(i18n.t('safeBrowser.downBody'))
    expect(text).toContain(`A hold was recorded at ${SINCE} when the appliance started its services.`)
    expect(text).toContain(`To fix: ${STEPS}`)
    expect(text.indexOf(SINCE)).toBeLessThan(text.indexOf(STEPS))
    expect(text.indexOf(STEPS)).toBeLessThan(text.indexOf(SUPPORT_LABEL))
    commandsOnlyUnderTheLabel(text, SUPPORT_LABEL)
    for (const claim of ['because', 'caused', 'due to']) expect(text.toLowerCase()).not.toContain(claim)
  })

  it.each([
    ['en-US', enReports],
    ['fr-FR', frReports],
    ['ar-SA', arReports],
  ])('keeps every %s hold string free of shell commands and of the stack', (_lng, file) => {
    const sb = file.safeBrowser
    for (const key of HOLD_KEYS) {
      expect(typeof sb[key]).toBe('string')
      expect(sb[key]).not.toMatch(SHELL)
    }
    // The support line: a plain label, then only the commands support sends.
    expect(sb.holdSupportSteps).toMatch(/^[^{]*\{\{commands\}\}$/)
    expect(sb.holdSupportSteps.replace('{{commands}}', '')).not.toMatch(SHELL)
  })

  it('keeps today’s box without the cause', async () => {
    const text = await textFor(DOWN)
    expect(text).toContain(i18n.t('safeBrowser.downBody'))
    expect(text).not.toContain(SINCE)
    expect(text).not.toContain('A hold was recorded')
  })

  it('shows nothing about a hold while the remote browser answers', async () => {
    const text = await textFor({
      available: true,
      engine: 'goblin',
      max_sessions: 2,
      active: 0,
      remaining: 2,
      cause: 'goblin_hold_recorded',
      hold: HOLD,
    })
    expect(text).not.toContain(SINCE)
    expect(text).not.toContain(i18n.t('safeBrowser.downTitle'))
  })

  it('ignores a cause it does not know, or a hold without its steps', async () => {
    for (const status of [
      { ...DOWN, cause: 'something_else', hold: HOLD },
      { ...DOWN, cause: 'goblin_hold_recorded', hold: { ...HOLD, admin_steps: '' } },
      { ...DOWN, cause: 'goblin_hold_recorded', hold: 'not an object' },
    ]) {
      const text = await textFor(status)
      expect(text).toContain(i18n.t('safeBrowser.downBody'))
      expect(text).not.toContain(SINCE)
    }
  })

  it.each(ALARM)('says the old safe browser may still run (%s), even while it answers', async (ownStop) => {
    const text = await textFor({ ...UP, cause: 'goblin_hold_recorded', hold: { ...HOLD, own_stop: ownStop } })
    expect(text).toContain(i18n.t('safeBrowser.holdStopFailedTitle'))
    expect(text).toContain(`A hold was recorded at ${SINCE}, ${STOP_FAILED}.`)
    expect(text).toContain(`To stop it: ${STEPS}`)
    commandsOnlyUnderTheLabel(text, SUPPORT_LABEL)
    expect(text).not.toContain(i18n.t('safeBrowser.downTitle'))
  })

  it.each(ALARM)('uses the stop-failed text in the unavailable box too (%s)', async (ownStop) => {
    const text = await textFor({ ...DOWN, cause: 'goblin_hold_recorded', hold: { ...HOLD, own_stop: ownStop } })
    expect(text).toContain(i18n.t('safeBrowser.downTitle'))
    expect(text).toContain(STOP_FAILED)
    expect(text).toContain(STEPS)
    commandsOnlyUnderTheLabel(text, SUPPORT_LABEL)
  })

  it.each(['stopped', 'none_running', 'maybe', 'STOP_FAILED', undefined])(
    'shows nothing while it answers when the own stop is %s',
    async (ownStop) => {
      const text = await textFor({ ...UP, cause: 'goblin_hold_recorded', hold: { ...HOLD, own_stop: ownStop } })
      expect(text).not.toContain(SINCE)
      expect(text).not.toContain(STOP_FAILED)
    },
  )

  it.each(['fr-FR', 'ar-SA'])('has its own %s text for a failed own stop', async (lng) => {
    await i18n.changeLanguage(lng)
    const text = await textFor({ ...UP, cause: 'goblin_hold_recorded', hold: { ...HOLD, own_stop: 'stop_failed' } })
    expect(text).toContain(SINCE)
    expect(text).toContain(STEPS)
    expect(text).not.toContain(STOP_FAILED)
    expect(text).not.toContain(SUPPORT_LABEL)
    commandsOnlyUnderTheLabel(text, i18n.t('safeBrowser.holdSupportSteps', { commands: '' }))
  })

  it.each(['fr-FR', 'ar-SA'])('has its own %s text for the hold', async (lng) => {
    await i18n.changeLanguage(lng)
    const text = await textFor({ ...DOWN, cause: 'goblin_hold_recorded', hold: HOLD })
    expect(text).toContain(SINCE)
    expect(text).toContain(STEPS)
    expect(text).not.toContain('A hold was recorded')
    expect(text).not.toContain(SUPPORT_LABEL)
    commandsOnlyUnderTheLabel(text, i18n.t('safeBrowser.holdSupportSteps', { commands: '' }))
  })
})
