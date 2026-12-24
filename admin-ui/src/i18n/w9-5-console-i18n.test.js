import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import en from './locales/en-US/system.json'
import fr from './locales/fr-FR/system.json'
import ar from './locales/ar-SA/system.json'

/**
 * W9-5 phase 2 (console): every string the chat, relay-mail and PagerDuty cards add exists in en-US,
 * fr-FR and ar-SA, the Arabic is Arabic (not a French or English copy), and every reason or state the
 * merged backend can answer has a phrase. The backend lists are read from the merged sidecar files,
 * so a new refusal code or PagerDuty state without a console phrase fails here.
 */

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '../../..')
const read = (rel) => readFileSync(join(ROOT, rel), 'utf8')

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

const EN = flat(en.mailSettings, 'mailSettings')
const FR = flat(fr.mailSettings, 'mailSettings')
const AR = flat(ar.mailSettings, 'mailSettings')

/** Keys W9-5 phase 2 adds (flat leaves and whole subtrees). */
const NEW_LEAVES = [
  'chatAdminOnly', 'chatSuperOnly', 'chatRetry', 'chatLoading', 'chatTypeWebhook', 'chatTypeOther',
  'chatStatusRefused', 'chatRefusedDo', 'chatLastSent', 'chatLastNotSent', 'chatNotSentDo', 'chatNotTested',
  'chatNotTestedDo', 'chatNamesOff', 'chatNamesOn', 'chatEdit', 'chatRemove', 'chatRemoveAsk',
  'chatRemoveConfirm', 'chatCancel', 'chatAddTitle', 'chatUrlHelp', 'chatNext', 'chatBack', 'chatSave',
  'chatLeavesNetwork', 'chatServiceUnknown', 'chatNamesDefault', 'chatPreviewTitle', 'chatPreviewHelp',
  'chatNamesLabel', 'chatNamesWarning', 'chatNamesOffNote', 'chatSaved', 'chatReasonOther',
  'passwordSet', 'passwordNotSet', 'passwordNeverShown', 'passwordReplace', 'passwordRemove',
  'passwordCancel', 'passwordWillRemove', 'clearLogin',
  'reason.clear_login_refused', 'reason.address_refused', 'reason.own_addresses_unknown', 'reason.cannot_resolve',
]
const NEW_TREES = ['mailSettings.chatReason.', 'mailSettings.chatSeverity.', 'mailSettings.pd.']

const newKeys = () => [
  ...NEW_LEAVES.map((k) => `mailSettings.${k}`),
  ...Object.keys(EN).filter((k) => NEW_TREES.some((p) => k.startsWith(p))),
]

const ARABIC = /[؀-ۿ]/
const placeholders = (s) => (String(s).match(/\{\{[^}]+\}\}/g) || []).sort()

/** Refusal codes the chat check and the pin can give (merged backend). */
function backendChatCodes() {
  const chat = read('sidecar/app/mail_engine/chat.py')
  const pin = read('sidecar/app/mail_engine/egress_pin.py')
  const codes = new Set([...chat.matchAll(/ChannelRefused\("([a-z_]+)"/g)].map((m) => m[1]))
  const phrases = pin.match(/PHRASES = \{([\s\S]*?)\n\}/)
  for (const m of (phrases?.[1] || '').matchAll(/"([a-z_]+)":/g)) codes.add(m[1])
  for (const m of chat.matchAll(/"reason": "([a-z_]+)"|reason="([a-z_]+)"/g)) codes.add(m[1] || m[2])
  return [...codes].sort()
}

/** States GET /admin/mail/pagerduty can answer (merged backend). */
function backendPagerDutyStates() {
  const src = read('sidecar/app/mail/pagerduty.py')
  const block = src.match(/MESSAGES = \{([\s\S]*?)\n\}/)
  return [...(block?.[1] || '').matchAll(/^\s+"([a-z_]+)":/gm)].map((m) => m[1]).sort()
}

describe('W9-5 console strings: en-US, fr-FR, ar-SA', () => {
  it('reads the backend lists (the guard is not empty)', () => {
    const codes = backendChatCodes()
    for (const c of ['plain_http', 'address_refused', 'own_addresses_unknown', 'cannot_resolve', 'pagerduty_via_alert_service', 'unreachable', 'channels_refused']) {
      expect(codes, c).toContain(c)
    }
    expect(backendPagerDutyStates()).toEqual([
      'active', 'alert_service_unreachable', 'not_available', 'not_configured',
      'removed_waiting_for_alert_service', 'saved_waiting_for_alert_service',
    ])
  })

  it('every chat refusal or send reason the backend gives has a phrase', () => {
    const missing = backendChatCodes().filter((c) => typeof EN[`mailSettings.chatReason.${c}`] !== 'string')
    expect(missing).toEqual([])
  })

  it('every PagerDuty state has a label, a meaning and what to do', () => {
    const missing = []
    for (const s of backendPagerDutyStates()) {
      for (const part of ['state', 'meaning', 'todo']) if (typeof EN[`mailSettings.pd.${part}.${s}`] !== 'string') missing.push(`${part}.${s}`)
    }
    expect(missing).toEqual([])
  })

  it('every new key exists, not empty, in the three languages with the same placeholders', () => {
    const keys = newKeys()
    expect(keys.length).toBeGreaterThan(80)
    const bad = []
    for (const k of keys) {
      for (const [lang, file] of [['en-US', EN], ['fr-FR', FR], ['ar-SA', AR]]) {
        if (typeof file[k] !== 'string' || !file[k].trim()) bad.push(`${lang} ${k} missing`)
      }
      if (JSON.stringify(placeholders(FR[k])) !== JSON.stringify(placeholders(EN[k]))) bad.push(`fr-FR ${k} placeholders`)
      if (JSON.stringify(placeholders(AR[k])) !== JSON.stringify(placeholders(EN[k]))) bad.push(`ar-SA ${k} placeholders`)
    }
    expect(bad, bad.join('\n')).toEqual([])
  })

  it('the subtrees have the same keys in the three languages', () => {
    for (const p of NEW_TREES) {
      const pick = (f) => Object.keys(f).filter((k) => k.startsWith(p)).sort()
      expect(pick(FR), `fr-FR ${p}`).toEqual(pick(EN))
      expect(pick(AR), `ar-SA ${p}`).toEqual(pick(EN))
    }
  })

  it('the Arabic is Arabic: an Arabic letter in every new value, never the French or English text', () => {
    const bad = []
    for (const k of newKeys()) {
      const v = AR[k]
      if (typeof v !== 'string') continue
      if (!ARABIC.test(v)) bad.push(`${k}: no Arabic letter`)
      if (v === FR[k] || v === EN[k]) bad.push(`${k}: copied`)
    }
    expect(bad, bad.join('\n')).toEqual([])
  })

  it('the four ar-SA values decided by the CTO under the founder delegation (review of 799d052c)', () => {
    expect(AR['mailSettings.chatNamesOff']).toBe('أسماء الأشخاص: تُستبدَل برمز.')
    expect(AR['mailSettings.passwordReplace']).toBe('أدخل كلمة مرور جديدة')
    expect(AR['mailSettings.pd.meaning.active']).toBe('ترسل خدمة التنبيهات الصفحات إلى PagerDuty.')
    expect(AR['mailSettings.chatSeverity.failure']).toBe('حرج')
  })

  it('the French is not the English text', () => {
    const copies = newKeys().filter((k) => typeof EN[k] === 'string' && FR[k] === EN[k])
    expect(copies).toEqual([])
  })

  it('labels use plain words: internal terms only in help texts (keys ending in Help)', () => {
    const JARGON = /Apprise|Alertmanager|routing_key|HMAC|egress|sidecar|mail engine|include_names|UPN\b|\bAPI\b|restart-stack|container/i
    const bad = []
    for (const k of newKeys()) {
      if (/Help$/.test(k)) continue
      for (const [lang, file] of [['en-US', EN], ['fr-FR', FR], ['ar-SA', AR]]) {
        if (JARGON.test(String(file[k] ?? ''))) bad.push(`${lang} ${k}: ${file[k]}`)
      }
    }
    expect(bad, bad.join('\n')).toEqual([])
  })

  it('no new string shows a link (examples stay in the existing hint and placeholder)', () => {
    const bad = newKeys().filter((k) => /[a-z][a-z0-9+.-]*:\/\//.test(String(EN[k] ?? '') + String(FR[k] ?? '') + String(AR[k] ?? '')))
    expect(bad).toEqual([])
  })
})
