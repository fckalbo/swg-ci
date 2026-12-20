/**
 * W6-R round 6 (CTO read of round 5): key_missing and other_key never promise that support puts back or
 * restores a key (no support action can edit secrets). The original key has to be back in the stack .env:
 * in a dev or lab checkout put it there and restart; on an appliance contact Amastan support. The ban on
 * support put-back / restore / replace wording in every locale string lives in w6r-audit-shortkey.test.js.
 */
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const localesDir = join(dirname(fileURLToPath(import.meta.url)), 'locales')
const LOCALES = ['en-US', 'fr-FR', 'ar-SA', 'de-DE', 'es-ES', 'ja-JP', 'pt-BR', 'zh-Hans']
const KEYS = ['health.auditTrail.key_missing.todo', 'health.auditTrail.other_key.todo']

const KEY_MISSING_EN =
  'Rows signed with the original key cannot be checked until that key is back in the stack .env. In a dev or lab checkout, put it back there and restart; on an appliance, contact Amastan support. A restart adds a new key, and rows signed with the old one then stay unverifiable.'
const OTHER_KEY_EN =
  "This appliance's key is not the one that signed the trail. Rows signed with the original key cannot be checked until it is back in the stack .env: in a dev or lab checkout, put it back there and restart; on an appliance, contact Amastan support."

function system(loc) {
  return JSON.parse(readFileSync(join(localesDir, loc, 'system.json'), 'utf8'))
}

function get(obj, path) {
  return path.split('.').reduce((o, k) => (o && typeof o === 'object' ? o[k] : undefined), obj)
}

describe('W6-R round 6: key_missing / other_key name the stack .env, not a support action', () => {
  it('en-US texts, exact', () => {
    expect(get(system('en-US'), 'health.auditTrail.key_missing.todo')).toBe(KEY_MISSING_EN)
    expect(get(system('en-US'), 'health.auditTrail.other_key.todo')).toBe(OTHER_KEY_EN)
  })

  it.each(LOCALES)('%s: names the stack .env and Amastan support; written, not copied', (loc) => {
    for (const key of KEYS) {
      const text = get(system(loc), key)
      const where = `${loc} ${key}: ${text}`
      expect(typeof text, where).toBe('string')
      expect(text, where).toContain('.env')
      expect(text, where).toContain('Amastan')
      if (loc !== 'en-US') expect(text, where).not.toBe(get(system('en-US'), key))
    }
  })
})
