// @vitest-environment happy-dom
import axe from 'axe-core'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import en from '@/i18n/locales/en-US/system.json'
import { buttonsNamed, click, mountForTest, settle } from '@/shared/lib/mountForTest.jsx'

/**
 * W9-6 part B, design §8: the "Use my monitoring" panel.
 * - GET /admin/monitoring/own (superadmin, interactive session) answers
 *   {on, source, updated_by, updated_at, stops, keeps, edition_runs_set, nothing_to_stop, note, applied,
 *   still_running} and, after backend round 3 (CTO RULING W9-6 Q-APPLIED), not_answering: [names].
 * - PUT /admin/monitoring/own {on} answers the same view, or 409 (the module list names obs_full) or 503
 *   (nothing changed). Both are answered in the console's own words, never the server's text.
 * - The console view (GET /admin/effective-config, modules.obs_full): state off_by_choice, or on with
 *   reason own_monitoring_not_applied | own_monitoring_not_answering | own_monitoring_not_verified, and
 *   own_monitoring {views: {name: running | off_by_choice | down | not_answering | not_verified},
 *   probe_age_s, stale, ttl_s}. not_answering and not_verified are never shown as off, and a running
 *   service is never hidden.
 * Only a super admin sees and uses it: other roles get a sentence, no call and no button.
 */

const h = vi.hoisted(() => ({ roles: ['superadmin'], own: null, eff: null, put: null, fail: {}, calls: [] }))
const w8 = vi.hoisted(() => ({ on: false }))

function httpError(status, detail) {
  return Object.assign(new Error(`HTTP ${status}`), { response: { status, data: { detail } } })
}

vi.mock('@/app/AuthContext.jsx', async () => {
  const { roleFlagsFromRoles: flags } = await import('@/app/consoleRoles.js')
  return {
    useAuth: () => ({ hydrated: true, user: { username: 'sara', roles: h.roles }, roles: h.roles, ...flags(h.roles) }),
  }
})

vi.mock('@/app/consoleW8.js', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, useConsoleW8: () => ({ ready: true, on: w8.on }) }
})

vi.mock('@/shared/lib/api.js', () => {
  const route = async (method, url, body) => {
    h.calls.push({ method, url, body })
    const key = `${method} ${url}`
    if (h.fail[key]) throw h.fail[key]
    if (key === 'GET /admin/monitoring/own') return { data: h.own }
    if (key === 'PUT /admin/monitoring/own') return { data: h.put ?? { ...h.own, on: body.on } }
    if (key === 'GET /admin/effective-config') return { data: h.eff }
    throw new Error(`unexpected ${key}`)
  }
  return {
    api: {
      get: vi.fn((url) => route('GET', url)),
      post: vi.fn((url, body) => route('POST', url, body)),
      put: vi.fn((url, body) => route('PUT', url, body)),
      delete: vi.fn((url) => route('DELETE', url)),
    },
  }
})

const { default: OwnMonitoringPanel } = await import('./OwnMonitoringPanel.jsx')

const O = en.ownMonitoring ?? {}
const SERVER_TEXT = 'SERVER-TEXT-must-not-show'
const STOPS = ['cadvisor', 'grafana_ha', 'loki', 'loki-init', 'otel-collector', 'promtail', 'tempo']
const UPDATED_AT = '2026-12-24T09:30:00+00:00'

const own = (over = {}) => ({
  on: false,
  source: 'default',
  updated_by: null,
  updated_at: null,
  stops: STOPS,
  keeps: ['prometheus', 'alertmanager', 'health'],
  edition_runs_set: true,
  nothing_to_stop: false,
  note: SERVER_TEXT,
  applied: null,
  still_running: [],
  ...over,
})
const onAnswer = (over = {}) => own({ on: true, source: 'switch', updated_by: 'sara', updated_at: UPDATED_AT, ...over })
const NOTHING = own({ stops: [], edition_runs_set: false, nothing_to_stop: true, note: SERVER_TEXT })

const obsFull = (views, over = {}) => ({
  state: 'on',
  reason: 'own_monitoring_not_verified',
  pack_needed: null,
  ram_mib: 0,
  own_monitoring: { views, probe_age_s: 12.3, stale: false, ttl_s: 30 },
  ...over,
})
const eff = (meta) => ({ layout: 'ha', registry_state: 'ok', modules: { obs_full: meta } })
const EFF_OFF = eff(obsFull({ grafana_ha: 'off_by_choice', loki: 'off_by_choice' }, { state: 'off_by_choice', reason: 'own_monitoring' }))

const name = (id) => O.service?.[id] ?? `\u0000missing service.${id}`
const fill = (s, vars) => String(s ?? '\u0000missing').replace(/\{\{(\w+)\}\}/g, (_, k) => String(vars[k]))
const esc = (v) => String(v ?? '\u0000missing').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
const re = (v) => new RegExp(`^\\s*${esc(v)}\\s*$`)
const calls = (method, url) => h.calls.filter((c) => c.method === method && (!url || c.url === url))
const text = (el) => (el?.textContent || '').replace(/\s+/g, ' ')

function reset() {
  h.roles = ['superadmin']
  h.own = own()
  h.eff = EFF_OFF
  h.put = null
  h.fail = {}
  h.calls = []
}

async function open(answer, { roles = ['superadmin'], effective = EFF_OFF } = {}) {
  h.own = answer
  h.eff = effective
  h.roles = roles
  const m = await mountForTest(<OwnMonitoringPanel />)
  await settle(6)
  const card = m.host.querySelector('[data-own-monitoring]')
  return { ...m, card }
}
const stateOf = (card) => card?.querySelector('[data-own-state]')?.getAttribute('data-own-state')
const dialog = () => document.body.querySelector('[role="alertdialog"]')

describe.each([
  ['W8 console off', false],
  ['W8 console on', true],
])('W9-6 Use my monitoring panel (%s)', (_label, on) => {
  beforeEach(() => {
    reset()
    w8.on = on
  })
  afterEach(async () => {
    document.body.innerHTML = ''
    await i18n.changeLanguage('en-US')
  })

  describe('what it switches off, and what stays on', () => {
    it('lists every service GET returns in stops, in plain words and by its technical name', async () => {
      const { card, unmount } = await open(own())
      const list = card.querySelector('[data-own-stops]')
      expect(list, 'stops list').toBeTruthy()
      const items = [...list.querySelectorAll('li')]
      expect(items.map((li) => li.getAttribute('data-service'))).toEqual(STOPS)
      for (const id of STOPS) expect(text(list)).toContain(name(id))
      for (const id of STOPS) expect(text(list)).toContain(id)
      await unmount()
    })

    it('a service the console has no plain name for is still listed, by its technical name', async () => {
      const { card, unmount } = await open(own({ stops: [...STOPS, 'new-thing'] }))
      const list = card.querySelector('[data-own-stops]')
      expect([...list.querySelectorAll('li')].map((li) => li.getAttribute('data-service'))).toContain('new-thing')
      expect(text(list)).toContain('new-thing')
      await unmount()
    })

    it('says "Prometheus and alerts stay on", in the console words, never the server note', async () => {
      const { card, unmount } = await open(own())
      expect(text(card)).toContain(O.keepsOn)
      expect(text(card)).not.toContain(SERVER_TEXT)
      await unmount()
    })

    it('says who changed the switch and when', async () => {
      const { card, unmount } = await open(onAnswer({ applied: true }))
      const who = card.querySelector('[data-own-changed]')
      expect(text(who)).toContain(fill(O.changedBy, { who: 'sara', when: new Date(UPDATED_AT).toLocaleString() }))
      await unmount()
    })

    it('a switch never changed from the console says so, never an empty "by" or "Invalid Date"', async () => {
      const { card, unmount } = await open(own({ source: 'seed', on: false }))
      const who = card.querySelector('[data-own-changed]')
      expect(text(who)).toContain(O.neverChanged)
      expect(text(card)).not.toMatch(/Invalid Date|undefined|null/)
      await unmount()
    })

    it('where stops is empty, it says "nothing to switch off on this edition" and lists nothing', async () => {
      for (const answer of [NOTHING, { ...NOTHING, on: true, source: 'switch', updated_by: 'sara', updated_at: UPDATED_AT }]) {
        const { card, unmount } = await open(answer)
        expect(stateOf(card)).toBe('nothing_here')
        expect(text(card)).toContain(O.state.nothing_here)
        expect(text(card)).toContain(O.keepsOn)
        expect(card.querySelector('[data-own-stops] li')).toBeNull()
        expect(text(card)).not.toContain(SERVER_TEXT)
        // Nothing runs, so the console view is not read.
        expect(calls('GET', '/admin/effective-config')).toEqual([])
        await unmount()
        h.calls = []
      }
    })
  })

  describe('applied, still_running and not_answering, as returned', () => {
    it('off: says off, what that means and what to do, and does not read the console view', async () => {
      const { card, unmount } = await open(own())
      expect(stateOf(card)).toBe('off')
      expect(text(card)).toContain(O.state.off)
      expect(text(card)).toContain(O.meaning.off)
      expect(text(card)).toContain(O.todo.off)
      expect(buttonsNamed(card, re(O.turnOn)).length).toBe(1)
      expect(calls('GET', '/admin/effective-config')).toEqual([])
      await unmount()
    })

    it('on and applied: says applied, nothing still runs', async () => {
      const { card, unmount } = await open(onAnswer({ applied: true, still_running: [] }))
      expect(stateOf(card)).toBe('applied')
      expect(text(card.querySelector('[data-own-applied]'))).toContain(O.appliedYes)
      expect(text(card.querySelector('[data-own-still-running]'))).toContain(O.none)
      expect(card.querySelector('[data-own-not-answering]')).toBeNull()
      expect(buttonsNamed(card, re(O.turnOff)).length).toBe(1)
      await unmount()
    })

    it('still_running: "Not applied yet: <service> still runs", applied no, and check again re-reads', async () => {
      const { card, unmount } = await open(onAnswer({ applied: false, still_running: ['loki'] }))
      expect(stateOf(card)).toBe('not_applied')
      expect(text(card)).toContain(fill(O.stillRunning, { service: name('loki') }))
      expect(text(card.querySelector('[data-own-applied]'))).toContain(O.appliedNo)
      expect(text(card.querySelector('[data-own-still-running]'))).toContain(name('loki'))
      expect(text(card)).not.toContain(O.meaning.applied)
      const before = calls('GET', '/admin/monitoring/own').length
      await click(buttonsNamed(card, re(O.checkAgain))[0])
      await settle(4)
      expect(calls('GET', '/admin/monitoring/own').length).toBeGreaterThan(before)
      await unmount()
    })

    it('not_answering present (round 3): "Not applied yet: <service> is not answering", never off, never applied', async () => {
      const { card, unmount } = await open(onAnswer({ applied: false, still_running: [], not_answering: ['grafana_ha'] }))
      expect(stateOf(card)).toBe('not_applied')
      expect(text(card)).toContain(fill(O.notAnswering, { service: name('grafana_ha') }))
      expect(text(card.querySelector('[data-own-not-answering]'))).toContain(name('grafana_ha'))
      expect(text(card.querySelector('[data-own-applied]'))).toContain(O.appliedNo)
      expect(text(card)).not.toContain(O.meaning.applied)
      expect(text(card.querySelector('[data-own-status]'))).not.toContain(O.view.off_by_choice)
      await unmount()
    })

    it('not_answering and still_running together: both named', async () => {
      const { card, unmount } = await open(onAnswer({ applied: false, still_running: ['loki'], not_answering: ['grafana_ha'] }))
      expect(text(card)).toContain(fill(O.stillRunning, { service: name('loki') }))
      expect(text(card)).toContain(fill(O.notAnswering, { service: name('grafana_ha') }))
      await unmount()
    })

    it('a not-answering service is never shown as applied, even if applied says true', async () => {
      const { card, unmount } = await open(onAnswer({ applied: true, still_running: [], not_answering: ['loki'] }))
      expect(stateOf(card)).toBe('not_applied')
      expect(text(card)).toContain(fill(O.notAnswering, { service: name('loki') }))
      expect(text(card)).not.toContain(O.meaning.applied)
      await unmount()
    })

    it('not_answering absent (today): no not-answering line, the rest unchanged', async () => {
      const answer = onAnswer({ applied: false, still_running: ['grafana_ha'] })
      expect('not_answering' in answer).toBe(false)
      const { card, unmount } = await open(answer)
      expect(card.querySelector('[data-own-not-answering]')).toBeNull()
      expect(text(card)).not.toContain(fill(O.notAnswering, { service: name('grafana_ha') }))
      expect(text(card)).toContain(fill(O.stillRunning, { service: name('grafana_ha') }))
      await unmount()
    })

    it('not_answering empty list: no not-answering line', async () => {
      const { card, unmount } = await open(onAnswer({ applied: true, still_running: [], not_answering: [] }))
      expect(stateOf(card)).toBe('applied')
      expect(card.querySelector('[data-own-not-answering]')).toBeNull()
      await unmount()
    })

    it('on with applied null: not checked yet, never applied', async () => {
      const { card, unmount } = await open(onAnswer({ applied: null, still_running: [] }))
      expect(stateOf(card)).toBe('not_verified')
      expect(text(card)).toContain(O.state.not_verified)
      expect(text(card)).not.toContain(O.meaning.applied)
      await unmount()
    })
  })

  describe('the console view: views per service, the probe age', () => {
    const VIEW_STATES = ['running', 'off_by_choice', 'down', 'not_answering', 'not_verified']

    it.each(VIEW_STATES)('Grafana %s is shown with its own label', async (view) => {
      const { card, unmount } = await open(onAnswer({ applied: true }), {
        effective: eff(obsFull({ grafana_ha: view, loki: 'running' }, { reason: 'own_monitoring_not_applied', still_running: ['loki'] })),
      })
      const row = card.querySelector('[data-own-view="grafana_ha"]')
      expect(row, 'grafana view row').toBeTruthy()
      expect(row.getAttribute('data-view')).toBe(view)
      expect(text(row)).toContain(O.view[view])
      expect(text(row)).toContain(name('grafana_ha'))
      if (view !== 'off_by_choice') expect(text(row)).not.toContain(O.view.off_by_choice)
      // A running Loki is never hidden.
      expect(text(card.querySelector('[data-own-view="loki"]'))).toContain(O.view.running)
      await unmount()
    })

    it('an unknown view value is "not checked yet", never off', async () => {
      const { card, unmount } = await open(onAnswer({ applied: true }), {
        effective: eff(obsFull({ grafana_ha: 'gone', loki: 'off_by_choice' })),
      })
      const row = card.querySelector('[data-own-view="grafana_ha"]')
      expect(row.getAttribute('data-view')).toBe('not_verified')
      expect(text(row)).toContain(O.view.not_verified)
      expect(text(row)).not.toContain(O.view.off_by_choice)
      await unmount()
    })

    it.each([
      ['off_by_choice', { state: 'off_by_choice', reason: 'own_monitoring' }, {}],
      ['not_applied', { reason: 'own_monitoring_not_applied', still_running: ['loki'] }, { loki: 'running' }],
      ['not_answering', { reason: 'own_monitoring_not_answering', not_answering: ['grafana_ha'] }, { grafana_ha: 'not_answering' }],
      ['not_verified', { reason: 'own_monitoring_not_verified' }, { grafana_ha: 'not_verified', loki: 'not_verified' }],
    ])('obs_full %s: the console summary says so', async (kind, over, views) => {
      const all = { grafana_ha: 'off_by_choice', loki: 'off_by_choice', ...views }
      const { card, unmount } = await open(onAnswer({ applied: true }), { effective: eff(obsFull(all, over)) })
      const box = card.querySelector('[data-own-console]')
      expect(box.getAttribute('data-console-state')).toBe(kind)
      expect(text(box)).toContain(O.console[kind])
      if (kind !== 'off_by_choice') expect(text(box.querySelector('[data-console-summary]'))).not.toContain(O.console.off_by_choice)
      await unmount()
    })

    it('says how long ago the console checked, in plain words', async () => {
      const { card, unmount } = await open(onAnswer({ applied: true }))
      expect(text(card.querySelector('[data-own-probe]'))).toContain(fill(O.probeAge, { seconds: 12 }))
      await unmount()
    })

    it('stale says "not checked recently", never off', async () => {
      const stale = obsFull({ grafana_ha: 'not_verified', loki: 'not_verified' })
      stale.own_monitoring = { ...stale.own_monitoring, probe_age_s: 95.1, stale: true }
      const { card, unmount } = await open(onAnswer({ applied: true }), { effective: eff(stale) })
      const probe = card.querySelector('[data-own-probe]')
      expect(text(probe)).toContain(O.probeStale)
      expect(text(probe)).not.toContain(fill(O.probeAge, { seconds: 95 }))
      expect(text(card.querySelector('[data-own-console]'))).not.toContain(O.view.off_by_choice)
      await unmount()
    })

    it('never checked (age null) says "not checked yet"', async () => {
      const never = obsFull({ grafana_ha: 'not_verified', loki: 'not_verified' })
      never.own_monitoring = { ...never.own_monitoring, probe_age_s: null, stale: true }
      const { card, unmount } = await open(onAnswer({ applied: true }), { effective: eff(never) })
      expect(text(card.querySelector('[data-own-probe]'))).toContain(O.probeNever)
      await unmount()
    })

    it('a console view that cannot be read says so and hides nothing', async () => {
      h.fail['GET /admin/effective-config'] = httpError(503, SERVER_TEXT)
      const { card, unmount } = await open(onAnswer({ applied: true }))
      const box = card.querySelector('[data-own-console]')
      expect(box.getAttribute('data-console-state')).toBe('unreadable')
      expect(text(box)).toContain(O.console.unreadable)
      expect(text(card)).not.toContain(SERVER_TEXT)
      await unmount()
    })
  })

  describe('ask before switching, and say what stops', () => {
    it('turn on: the question names every service that stops and that Prometheus and alerts stay on; cancel sends nothing', async () => {
      const { card, unmount } = await open(own())
      await click(buttonsNamed(card, re(O.turnOn))[0])
      await settle(2)
      const d = dialog()
      expect(d, 'confirmation').toBeTruthy()
      expect(text(d)).toContain(O.askOnTitle)
      for (const id of STOPS) expect(text(d)).toContain(name(id))
      expect(text(d)).toContain(O.keepsOn)
      const cancel = [...d.querySelectorAll('button')].find((b) => b.textContent.trim() !== O.confirmOn)
      await click(cancel)
      await settle(2)
      expect(dialog()).toBeNull()
      expect(calls('PUT')).toEqual([])
      await unmount()
    })

    it('turn on, confirmed: PUT {on: true}, then the new state is shown', async () => {
      h.put = onAnswer({ applied: true })
      const { card, unmount } = await open(own())
      await click(buttonsNamed(card, re(O.turnOn))[0])
      await settle(2)
      await click(buttonsNamed(dialog(), re(O.confirmOn))[0])
      await settle(6)
      expect(calls('PUT', '/admin/monitoring/own').map((c) => c.body)).toEqual([{ on: true }])
      expect(stateOf(card)).toBe('applied')
      await unmount()
    })

    it('turn off, confirmed: the question names what starts again; PUT {on: false}', async () => {
      h.put = own()
      const { card, unmount } = await open(onAnswer({ applied: true }))
      await click(buttonsNamed(card, re(O.turnOff))[0])
      await settle(2)
      expect(text(dialog())).toContain(O.askOffTitle)
      expect(text(dialog())).toContain(name('grafana_ha'))
      await click(buttonsNamed(dialog(), re(O.confirmOff))[0])
      await settle(6)
      expect(calls('PUT', '/admin/monitoring/own').map((c) => c.body)).toEqual([{ on: false }])
      expect(stateOf(card)).toBe('off')
      await unmount()
    })

    it('turn on where nothing runs: the question says nothing stops', async () => {
      const { card, unmount } = await open(NOTHING)
      await click(buttonsNamed(card, re(O.turnOn))[0])
      await settle(2)
      expect(text(dialog())).toContain(O.askOnNothing)
      await unmount()
    })
  })

  describe('refusals in plain words, never the server text', () => {
    async function refuse(err) {
      h.fail['PUT /admin/monitoring/own'] = err
      const { card, unmount } = await open(own())
      await click(buttonsNamed(card, re(O.turnOn))[0])
      await settle(2)
      await click(buttonsNamed(dialog(), re(O.confirmOn))[0])
      await settle(6)
      const box = card.querySelector('[data-own-error]')
      return { card, box, unmount }
    }

    it('409 (the module list names obs_full): says so and that nothing changed', async () => {
      const { card, box, unmount } = await refuse(httpError(409, SERVER_TEXT))
      expect(box.getAttribute('data-own-error')).toBe('conflict')
      expect(text(box)).toContain(O.error.conflict)
      expect(text(card)).not.toContain(SERVER_TEXT)
      expect(stateOf(card)).toBe('off')
      await unmount()
    })

    it('503: "nothing changed" in the console words', async () => {
      for (const detail of [SERVER_TEXT, 'MongoDB not available', 'The switch was not saved; the previous state was restored.']) {
        const { card, box, unmount } = await refuse(httpError(503, detail))
        expect(box.getAttribute('data-own-error')).toBe('not_applied')
        expect(text(box)).toContain(O.error.notApplied)
        expect(text(card)).not.toContain(detail)
        await unmount()
      }
    })

    it('403: only a super admin with a console session can change it', async () => {
      const { card, box, unmount } = await refuse(httpError(403, SERVER_TEXT))
      expect(box.getAttribute('data-own-error')).toBe('not_allowed')
      expect(text(box)).toContain(O.error.notAllowed)
      expect(text(card)).not.toContain(SERVER_TEXT)
      await unmount()
    })

    it('any other failure: does not say it changed, offers to check again', async () => {
      const { card, box, unmount } = await refuse(new Error(SERVER_TEXT))
      expect(box.getAttribute('data-own-error')).toBe('unknown')
      expect(text(box)).toContain(O.error.unknown)
      expect(text(card)).not.toContain(SERVER_TEXT)
      expect(buttonsNamed(card, re(O.checkAgain)).length).toBeGreaterThan(0)
      await unmount()
    })

    it('a GET that fails says it cannot be read, in plain words, with check again', async () => {
      h.fail['GET /admin/monitoring/own'] = httpError(503, SERVER_TEXT)
      const { card, unmount } = await open(own())
      expect(stateOf(card)).toBe('unreadable')
      expect(text(card)).toContain(O.error.readFailed)
      expect(text(card)).not.toContain(SERVER_TEXT)
      expect(buttonsNamed(card, re(O.turnOn)).length).toBe(0)
      expect(buttonsNamed(card, re(O.checkAgain)).length).toBe(1)
      await unmount()
    })

    it.each([
      ['null', null],
      ['no on field', { stops: STOPS }],
      ['on is not a boolean', { ...own(), on: 'yes' }],
    ])('a malformed GET answer (%s) cannot be read: no switch, no state', async (_n, answer) => {
      const { card, unmount } = await open(answer)
      expect(stateOf(card)).toBe('unreadable')
      expect(buttonsNamed(card, re(O.turnOn)).length).toBe(0)
      expect(buttonsNamed(card, re(O.turnOff)).length).toBe(0)
      await unmount()
    })
  })

  describe('only a super admin sees and uses it', () => {
    it.each([[['admin']], [['auditor']], [['soc_analyst']], [['policy_editor']], [['helpdesk']]])(
      'roles %j: a sentence, no call and no button',
      async (roles) => {
        const { card, unmount } = await open(own(), { roles })
        expect(text(card)).toContain(O.superOnly)
        expect(card.querySelectorAll('button').length).toBe(0)
        expect(h.calls).toEqual([])
        await unmount()
      },
    )
  })
})

const AXE = { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22a', 'wcag22aa'] } }
// happy-dom has no layout or CSS: colour contrast stays a manual QA check (as in src/a11y/w8cAxe.test.jsx).
// link-in-text-block compares a link's colour with the text around it, so it needs computed colours too.
const CANNOT_EVALUATE_HERE = new Set(['color-contrast', 'label-content-name-mismatch', 'link-in-text-block'])

async function audit(context) {
  const r = await axe.run(context, AXE)
  return {
    violations: r.violations.map((v) => ({ id: v.id, nodes: v.nodes.map((n) => n.html.slice(0, 120)) })),
    unknown: r.incomplete.filter((v) => !CANNOT_EVALUATE_HERE.has(v.id)).map((v) => v.id),
  }
}

const AXE_STATES = [
  ['off', own(), ['superadmin']],
  ['applied, with the console view', onAnswer({ applied: true }), ['superadmin']],
  ['not applied: still running and not answering', onAnswer({ applied: false, still_running: ['loki'], not_answering: ['grafana_ha'] }), ['superadmin']],
  ['nothing to switch off', NOTHING, ['superadmin']],
  ['cannot be read', null, ['superadmin']],
  ['not a super admin', own(), ['admin']],
]

describe.each([
  ['en-US', 'ltr', 'light', false],
  ['en-US', 'ltr', 'dark', false],
  ['ar-SA', 'rtl', 'light', false],
  ['ar-SA', 'rtl', 'dark', false],
  ['en-US', 'ltr', 'light', true],
  ['ar-SA', 'rtl', 'dark', true],
])('Use my monitoring panel axe WCAG 2.2 A/AA (%s, %s, %s, W8 %s)', (lang, dir, theme, on) => {
  beforeAll(async () => {
    await i18n.changeLanguage(lang)
    document.documentElement.lang = lang
    document.documentElement.dir = dir
    document.documentElement.classList.toggle('dark', theme === 'dark')
  })
  afterAll(async () => {
    await i18n.changeLanguage('en-US')
    document.documentElement.lang = 'en-US'
    document.documentElement.dir = 'ltr'
    document.documentElement.classList.remove('dark')
  })
  beforeEach(() => {
    reset()
    w8.on = on
  })
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it.each(AXE_STATES)('%s: zero violations', async (_n, answer, roles) => {
    const { host, unmount } = await open(answer, { roles })
    expect(host.querySelector('[data-own-monitoring]')).toBeTruthy()
    const res = await audit(host)
    expect(res.violations).toEqual([])
    expect(res.unknown).toEqual([])
    await unmount()
  })

  it('the confirmation dialog: zero violations', async () => {
    const { host, card, unmount } = await open(own())
    await click(buttonsNamed(card, /./).find((b) => b.textContent.trim() === i18n.t('ownMonitoring.turnOn')))
    await settle(2)
    expect(dialog()).toBeTruthy()
    const res = await audit(document.body)
    expect(res.violations).toEqual([])
    expect(res.unknown).toEqual([])
    void host
    await unmount()
  })
})
