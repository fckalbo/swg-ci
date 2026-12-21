/**
 * W6F round 2 (P3 W6F-UPSTREAM-PROBE-TARGETS): the internet check's addresses were set only through the
 * environment, so a site whose firewall blocks 1.1.1.1 / 8.8.8.8 got a false "Unreachable" and a false
 * alert. Network > Overview now has an "Internet check" card for superadmins:
 *   GET/PUT/DELETE /admin/network/internet-check, POST /admin/network/internet-check/test
 * The Test button runs one check now and says the result in plain words; refused addresses are said
 * plainly too. English, French and Arabic by hand; the other locales show English until reviewed.
 */
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import {
  internetCheckErrorWords,
  internetCheckResultWords,
  internetCheckSourceWords,
  parseTargetsText,
} from './internetCheck.js'

const here = dirname(fileURLToPath(import.meta.url))
const src = (rel) => readFileSync(join(here, rel), 'utf8')
const localesDir = join(here, '../../../i18n/locales')
const HAND = ['en-US', 'fr-FR', 'ar-SA']
const KEYS = [
  'title',
  'subtitle',
  'targetsLabel',
  'targetsHelp',
  'dnsNameLabel',
  'dnsNameHelp',
  'sourceConsole',
  'sourceEnvironment',
  'sourceDefault',
  'test',
  'testing',
  'save',
  'saving',
  'saved',
  'reset',
  'resetDone',
  'loadError',
  'reachableTitle',
  'reachableBody',
  'unreachableTitle',
  'unreachableBody',
  'dnsDownTitle',
  'dnsDownBody',
  'notSetUpTitle',
  'notSetUpBody',
  'errorTargetsRefused',
  'errorTargetsEmpty',
  'errorDnsName',
  'errorStore',
  'errorTooManyTests',
]

function systemJson(loc) {
  return JSON.parse(readFileSync(join(localesDir, loc, 'system.json'), 'utf8'))
}

function tFor(loc) {
  const own = systemJson(loc)
  const fallback = systemJson('en-US')
  const find = (root, key) => key.split('.').reduce((o, k) => (o && typeof o === 'object' ? o[k] : undefined), root)
  return (key, opts) => {
    const hit = find(own, key) ?? find(fallback, key)
    if (typeof hit !== 'string') return key
    return hit.replace(/\{\{(\w+)\}\}/g, (_m, name) => String(opts?.[name] ?? ''))
  }
}

const en = tFor('en-US')
const apiError = (status, detail) => ({ response: { status, data: { detail } } })

describe('Internet check card: words', () => {
  it('has every string in English, French and Arabic, written by hand', () => {
    for (const loc of HAND) {
      const block = systemJson(loc).networkInternetCheck || {}
      for (const k of KEYS) expect(typeof block[k], `${loc} ${k}`).toBe('string')
    }
    const enBlock = systemJson('en-US').networkInternetCheck
    for (const loc of ['fr-FR', 'ar-SA']) {
      const block = systemJson(loc).networkInternetCheck
      for (const k of KEYS.filter((x) => !['test'].includes(x))) expect(block[k], `${loc} ${k}`).not.toBe(enBlock[k])
    }
    expect(systemJson('ar-SA').networkInternetCheck.title).toMatch(/[؀-ۿ]/)
  })

  it('says a test result in plain words', () => {
    const ok = internetCheckResultWords({ state: 'reachable', tcp: { ok: true }, dns: { ok: true } }, en)
    expect(ok.tone).toBe('ok')
    expect(ok.title).toMatch(/^Reachable/)
    const down = internetCheckResultWords({ state: 'unreachable', tcp: { ok: false }, dns: { ok: true } }, en)
    expect(down.tone).toBe('bad')
    expect(down.title).toMatch(/^Unreachable/)
    expect(down.body).toMatch(/firewall/) // the reason this setting exists
    const dns = internetCheckResultWords({ state: 'dns_down', tcp: { ok: true }, dns: { ok: false } }, en)
    expect(dns.tone).toBe('bad')
    expect(dns.title).toMatch(/^DNS not answering/)
    const none = internetCheckResultWords({ state: 'not_known', tcp: { ok: null }, dns: { ok: true } }, en)
    expect(none.tone).toBe('warn')
    expect(none.title).toMatch(/^Check not set up/)
    expect(internetCheckResultWords({ state: 'something_new' }, en).title).toMatch(/^Check not set up/)
    const fr = internetCheckResultWords({ state: 'unreachable' }, tFor('fr-FR'))
    expect(fr.title).not.toBe(down.title)
  })

  it('says why a value is refused, naming the refused addresses', () => {
    const refused = internetCheckErrorWords(
      apiError(422, { code: 'targets_refused', refused: ['10.0.0.1:443', 'intranet.corp:443'] }),
      en,
    )
    expect(refused).toContain('10.0.0.1:443')
    expect(refused).toContain('intranet.corp:443')
    expect(refused).toMatch(/public/)
    expect(internetCheckErrorWords(apiError(422, { code: 'targets_empty' }), en)).toBe(
      en('networkInternetCheck.errorTargetsEmpty'),
    )
    expect(internetCheckErrorWords(apiError(422, { code: 'dns_name_refused' }), en)).toBe(
      en('networkInternetCheck.errorDnsName'),
    )
    expect(internetCheckErrorWords(apiError(503, { code: 'store_unavailable' }), en)).toBe(
      en('networkInternetCheck.errorStore'),
    )
    expect(internetCheckErrorWords(apiError(500, 'boom'), en)).toBe('boom')
  })

  it('round 3: says plainly that an address is not a name and that there were too many tests', () => {
    expect(en('networkInternetCheck.errorDnsName')).toMatch(/not an address/)
    const tooMany = internetCheckErrorWords(apiError(429, { code: 'test_rate_limited' }), en)
    expect(tooMany).toBe(en('networkInternetCheck.errorTooManyTests'))
    expect(tooMany).toMatch(/6/)
    expect(tooMany).toMatch(/minute/)
    expect(internetCheckErrorWords(apiError(429, { code: 'test_rate_limited' }), tFor('fr-FR'))).not.toBe(tooMany)
  })

  it('says where the addresses come from', () => {
    expect(internetCheckSourceWords('console', en)).toBe(en('networkInternetCheck.sourceConsole'))
    expect(internetCheckSourceWords('environment', en)).toBe(en('networkInternetCheck.sourceEnvironment'))
    expect(internetCheckSourceWords('default', en)).toBe(en('networkInternetCheck.sourceDefault'))
  })

  it('the Health row says "Check not set up" when the addresses are refused or empty', () => {
    const note = systemJson('en-US').healthPage.internetCheckNotSetUp
    expect(note).toMatch(/^Check not set up/)
    expect(note).toMatch(/Network/)
    for (const loc of ['fr-FR', 'ar-SA']) expect(systemJson(loc).healthPage.internetCheckNotSetUp).not.toBe(note)
  })
})

describe('Internet check card: wiring', () => {
  it('reads one address per line or comma', () => {
    expect(parseTargetsText(' 9.9.9.9:443\n208.67.222.222:443 , \n\n149.112.112.112:443 ')).toEqual([
      '9.9.9.9:443',
      '208.67.222.222:443',
      '149.112.112.112:443',
    ])
    expect(parseTargetsText('   ')).toEqual([])
  })

  it('calls the sidecar setting, is for superadmins only and sits on Network > Overview', () => {
    const api = src('../../../shared/lib/adminApi.js')
    expect(api).toContain("'/admin/network/internet-check'")
    expect(api).toContain("'/admin/network/internet-check/test'")
    for (const fn of ['getInternetCheck', 'putInternetCheck', 'resetInternetCheck', 'testInternetCheck']) {
      expect(api).toContain(`export async function ${fn}(`)
    }
    const panel = src('../InternetCheckPanel.jsx')
    expect(panel).toMatch(/isSuperadmin/)
    expect(panel).toMatch(/if \(!isSuperadmin\) return null/)
    const page = src('../../system/network/NetworkPage.jsx')
    expect(page).toContain("import InternetCheckPanel from '@/features/network/InternetCheckPanel.jsx'")
    expect(page).toMatch(/tab === 'overview' \? \(\s*<>\s*<NetworkOverviewPanel \/>\s*<InternetCheckPanel \/>/)
  })
})
