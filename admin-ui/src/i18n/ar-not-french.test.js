import { describe, expect, it } from 'vitest'
import { AR_NOT_FRENCH_ALLOWLIST, AR_NOT_FRENCH_ALLOWLIST_MAX } from './ar-not-french-allowlist.js'

/**
 * I18N-AR-FRENCH (W9-0): the Arabic console must not show French text copied from fr-FR.
 *
 * A value counts as copied when the ar-SA value has no Arabic letter (U+0600-06FF), equals the fr-FR
 * value at the same key byte for byte, and differs from en-US.
 */

const modules = import.meta.glob('./locales/{en-US,fr-FR,ar-SA}/*.json', { eager: true })

const ARABIC_LETTER = /[؀-ۿ]/

function flat(obj, prefix = '') {
  /** @type {Record<string, unknown>} */
  const out = {}
  if (!obj || typeof obj !== 'object') return out
  for (const [k, v] of Object.entries(obj)) {
    const p = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) Object.assign(out, flat(v, p))
    else out[p] = v
  }
  return out
}

function load(lang, ns) {
  const mod = modules[`./locales/${lang}/${ns}.json`]
  return mod ? flat(/** @type {{ default: object }} */ (mod).default) : {}
}

const AR_NAMESPACES = Object.keys(modules)
  .filter((p) => p.startsWith('./locales/ar-SA/'))
  .map((p) => p.slice('./locales/ar-SA/'.length, -'.json'.length))
  .sort()

const allowlisted = new Set(AR_NOT_FRENCH_ALLOWLIST.map((e) => `${e.ns}:${e.key}`))

/** Keys whose ar-SA value was a French copy at 6c46734a (127 values, all in system.json). */
const FIXED_SYSTEM_KEYS = {
  mailSettings: [
    'title', 'configured', 'notConfigured', 'subtitle', 'host', 'security', 'none', 'port', 'user',
    'password', 'passwordKeep', 'from', 'superOnly', 'testTitle', 'testHint', 'sending', 'send', 'sent',
    'logTitle', 'logEmpty', 'colTime', 'colTo', 'colSubject', 'colStatus', 'stSent', 'reason.not_configured',
    'reason.no_valid_recipient', 'reason.auth_failed', 'reason.recipient_refused', 'reason.tls_not_supported',
    'reason.tls_error', 'reason.unreachable', 'reason.smtp_error', 'reason.no_channels',
    'reason.channel_refused', 'reason.attachment_too_large', 'chatTitle', 'chatHint', 'chatEmpty', 'chatUrl',
    'chatTest', 'chatSent', 'snmpTitle', 'snmpHint', 'snmpHost', 'snmpCommunity', 'snmpEnabled', 'snmpTest',
    'snmpSent', 'snmpOid', 'm365Tenant', 'm365Client', 'm365Secret', 'm365Boxes', 'm365Enabled', 'm365Test',
    'm365Run', 'm365Running', 'm365Ok', 'm365Ran', 'm365BoxOk', 'm365Reason.not_configured',
    'm365Reason.auth_failed', 'm365Reason.unreachable', 'm365Reason.mailbox_denied',
  ],
  notifPrefs: [
    'title', 'subtitle', 'alwaysImmediate', 'whenTitle', 'email', 'emailHint', 'dailyTime', 'weeklyDay',
    'quiet', 'quietFrom', 'quietTo', 'save', 'saving', 'saved', 'cat.system', 'cat.security', 'cat.licence',
    'cat.identity', 'cat.devices', 'cat.reports', 'catHint.system', 'catHint.security', 'catHint.licence',
    'catHint.identity', 'catHint.devices', 'catHint.reports', 'freq.immediate', 'freq.hourly', 'freq.daily',
    'freq.weekly', 'freq.off', 'day.mon', 'day.tue', 'day.wed', 'day.thu', 'day.fri', 'day.sat', 'day.sun',
    'lang', 'sharedTitle', 'sharedHint', 'sharedRemove', 'sharedEmpty', 'sharedEmail', 'sharedAdd',
    'sharedSuperOnly',
  ],
  notifications: [
    'title', 'subtitle', 'view_open', 'view_resolved', 'emptyOpen', 'emptyResolved', 'whatToDo', 'ackedBy',
    'seen', 'bellOpen', 'bellNone', 'sev_critical', 'sev_warning', 'state_open', 'state_acknowledged',
    'state_resolved',
  ],
}
const FIXED_KEYS = Object.entries(FIXED_SYSTEM_KEYS).flatMap(([section, keys]) =>
  keys.map((k) => `${section}.${k}`),
)

/** `{{placeholders}}`, `<tags>` and Apprise-style `scheme://` tokens, as a sorted multiset. */
function protectedTokens(value) {
  const s = String(value ?? '')
  const found = [
    ...(s.match(/\{\{[^}]*\}\}/g) || []).map((x) => x.replace(/\s+/g, '')),
    ...(s.match(/<\/?[A-Za-z][^>]*>/g) || []),
    ...(s.match(/\b[a-z][a-z0-9+.-]*:\/\//g) || []),
  ]
  return found.sort()
}

describe('ar-SA does not copy French from fr-FR (I18N-AR-FRENCH)', () => {
  it('covers all 14 ar-SA namespaces', () => {
    expect(AR_NAMESPACES).toHaveLength(14)
  })

  it('no ar-SA value is a fr-FR copy (no Arabic letter, equals fr-FR, differs from en-US)', () => {
    /** @type {string[]} */
    const hits = []
    for (const ns of AR_NAMESPACES) {
      const ar = load('ar-SA', ns)
      const fr = load('fr-FR', ns)
      const en = load('en-US', ns)
      for (const [key, value] of Object.entries(ar)) {
        if (typeof value !== 'string') continue
        if (ARABIC_LETTER.test(value)) continue
        if (value !== fr[key]) continue
        if (value === en[key]) continue
        if (allowlisted.has(`${ns}:${key}`)) continue
        hits.push(`${ns}:${key}`)
      }
    }
    expect(hits, `${hits.length} ar-SA values copied from fr-FR:\n${hits.join('\n')}`).toEqual([])
  })

  it('the allowlist cannot hide French: each entry exists with its listed value, at most 4 entries', () => {
    expect(AR_NOT_FRENCH_ALLOWLIST.length).toBeLessThanOrEqual(AR_NOT_FRENCH_ALLOWLIST_MAX)
    expect(AR_NOT_FRENCH_ALLOWLIST_MAX).toBe(4)
    expect(allowlisted.size, 'duplicate allowlist entry').toBe(AR_NOT_FRENCH_ALLOWLIST.length)
    /** @type {string[]} */
    const stale = []
    for (const e of AR_NOT_FRENCH_ALLOWLIST) {
      expect(typeof e.reason === 'string' && e.reason.trim().length > 0, `${e.ns}:${e.key} has no reason`).toBe(
        true,
      )
      const ar = load('ar-SA', e.ns)
      if (!AR_NAMESPACES.includes(e.ns) || ar[e.key] !== e.value) stale.push(`${e.ns}:${e.key}`)
    }
    expect(stale, `stale allowlist entries: ${stale.join(', ')}`).toEqual([])
  })

  it('the fixed keys keep the same placeholders, tags and scheme:// tokens as en-US', () => {
    expect(FIXED_KEYS).toHaveLength(127)
    const ar = load('ar-SA', 'system')
    const en = load('en-US', 'system')
    /** @type {string[]} */
    const missing = FIXED_KEYS.filter((k) => typeof ar[k] !== 'string' || typeof en[k] !== 'string')
    expect(missing, `missing keys: ${missing.join(', ')}`).toEqual([])
    /** @type {string[]} */
    const drift = []
    for (const k of FIXED_KEYS) {
      const a = protectedTokens(ar[k])
      const b = protectedTokens(en[k])
      if (JSON.stringify(a) !== JSON.stringify(b)) drift.push(`${k}: ar ${JSON.stringify(a)} en ${JSON.stringify(b)}`)
    }
    expect(drift, drift.join('\n')).toEqual([])
  })
})
