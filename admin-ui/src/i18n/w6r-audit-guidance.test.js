/**
 * W6-R round 2 (CTO read of 74f130f9): the admin-trail signing guidance names a control that exists.
 * There is no restart on the console's System page. True: restarting the appliance runs the stack start,
 * which adds a missing AUDIT_CHAIN_SIGNING_KEY by itself and never changes a set one (a key shorter than
 * 32 characters is kept; round 5: it is replaced in the stack .env, never by a support action).
 */
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const localesDir = join(dirname(fileURLToPath(import.meta.url)), 'locales')
const LOCALES = ['en-US', 'fr-FR', 'ar-SA', 'de-DE', 'es-ES', 'ja-JP', 'pt-BR', 'zh-Hans']

const KEYS = [
  ['investigate', 'adminChanges.verifyUnsignedTodo'],
  ['system', 'healthPage.auditSigningMissing'],
  ['system', 'healthPage.auditSigningTooShort'],
  ['system', 'health.auditTrail.unsigned.todo'],
  ['system', 'health.auditTrail.key_missing.todo'],
  ['system', 'health.auditTrail.other_key.todo'],
]

// "System page" + "restart", in each locale's words (the page name as that locale's console shows it).
const SYSTEM_PAGE = {
  'en-US': [/System page/i, /restart/i],
  'fr-FR': [/page Système/i, /redémarr/i],
  'ar-SA': [/صفحة النظام/, /تشغيل/],
  'de-DE': [/Seite System/i, /neu/i],
  'es-ES': [/página System/i, /reinici/i],
  'ja-JP': [/「System」ページ/, /再起動/],
  'pt-BR': [/página System/i, /reinici/i],
  'zh-Hans': [/“System”页面/, /重启/],
}

// "restart the appliance" in each locale.
const RESTART_APPLIANCE = {
  'en-US': /restart the appliance\b(?!['’]s)/i,
  'fr-FR': /redémarrez l’appareil/i,
  'ar-SA': /أعد تشغيل الجهاز/,
  'de-DE': /das Gerät neu/,
  'es-ES': /reinicie el aparato/i,
  'ja-JP': /装置を再起動/,
  'pt-BR': /reinicie o aparelho/i,
  'zh-Hans': /重启设备/,
}

function load(loc, ns) {
  return JSON.parse(readFileSync(join(localesDir, loc, `${ns}.json`), 'utf8'))
}

function get(obj, path) {
  return path.split('.').reduce((o, k) => (o && typeof o === 'object' ? o[k] : undefined), obj)
}

describe('W6-R round 2: trail signing guidance points at a real control', () => {
  it.each(LOCALES)('%s: no string under these keys sends the operator to a System page restart', (loc) => {
    const [page, restart] = SYSTEM_PAGE[loc]
    for (const [ns, key] of KEYS) {
      const text = get(load(loc, ns), key)
      expect(typeof text, `${loc} ${ns}:${key}`).toBe('string')
      expect(page.test(text) && restart.test(text), `${loc} ${ns}:${key}: ${text}`).toBe(false)
    }
  })

  it.each(LOCALES)('%s: each says to restart the appliance', (loc) => {
    for (const [ns, key] of KEYS) {
      // Round 5: a restart keeps a short key, so that text sends an appliance to Amastan support instead
      // (pinned in w6r-audit-shortkey.test.js). Round 6: key_missing / other_key need the original key back
      // in the stack .env, which a restart does not do (pinned in w6r-audit-r6.test.js).
      if (
        key === 'healthPage.auditSigningTooShort' ||
        key === 'health.auditTrail.key_missing.todo' ||
        key === 'health.auditTrail.other_key.todo'
      )
        continue
      const text = get(load(loc, ns), key)
      expect(text, `${loc} ${ns}:${key}`).toMatch(RESTART_APPLIANCE[loc])
    }
  })

  it('en-US words: a restart adds a missing key; a short key needs support; a lost key cannot be recovered by it', () => {
    const sys = load('en-US', 'system')
    const inv = load('en-US', 'investigate')
    const adds = /restart the appliance: on start it adds a missing signing key by itself/i
    expect(get(inv, 'adminChanges.verifyUnsignedTodo')).toMatch(adds)
    expect(get(sys, 'healthPage.auditSigningMissing')).toMatch(adds)
    expect(get(sys, 'health.auditTrail.unsigned.todo')).toMatch(adds)
    const short = get(sys, 'healthPage.auditSigningTooShort')
    expect(short).toMatch(/a restart keeps a key that is set/i)
    expect(short).toMatch(/on an appliance, contact Amastan support/i)
    expect(short).not.toMatch(/support (must|can) replace/i)
    expect(short).not.toMatch(/adds a missing signing key/i)
    expect(get(sys, 'health.auditTrail.unsigned.todo')).toMatch(/32 characters/)
    expect(get(sys, 'health.auditTrail.key_missing.todo')).toMatch(/original key/i)
    expect(get(sys, 'health.auditTrail.key_missing.todo')).toMatch(/stay unverifiable/i)
    expect(get(sys, 'health.auditTrail.other_key.todo')).not.toMatch(/adds a missing signing key/i)
  })

  it('no en-US string anywhere tells the operator to restart from the System page', () => {
    const offenders = []
    const walk = (o, path, ns) => {
      if (typeof o === 'string') {
        if (/System page/i.test(o) && /restart/i.test(o)) offenders.push(`${ns}:${path}`)
      } else if (o && typeof o === 'object') {
        for (const [k, v] of Object.entries(o)) walk(v, path ? `${path}.${k}` : k, ns)
      }
    }
    for (const file of readdirSync(join(localesDir, 'en-US')).filter((f) => f.endsWith('.json'))) {
      const ns = file.replace(/\.json$/, '')
      walk(load('en-US', ns), '', ns)
    }
    expect(offenders).toEqual([])
  })
})
