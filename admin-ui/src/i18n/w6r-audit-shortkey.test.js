/**
 * W6-R round 5 (CTO read of round 4): never promise that support can replace a short signing key.
 * No break-glass support action can edit secrets. A restart keeps a key that is set (blank counts as
 * missing); Setup makes a long key, so a short one means the stack .env was edited by hand: in a dev or
 * lab checkout put a long key there and restart; on an appliance contact Amastan support.
 */
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const localesDir = join(dirname(fileURLToPath(import.meta.url)), 'locales')
const LOCALES = ['en-US', 'fr-FR', 'ar-SA', 'de-DE', 'es-ES', 'ja-JP', 'pt-BR', 'zh-Hans']

const KEYS = [
  ['investigate', 'adminChanges.verifyUnsignedTodo'],
  ['system', 'healthPage.auditSigningTooShort'],
  ['system', 'health.auditTrail.unsigned.todo'],
]

// Support replacing, putting back or restoring the key (round 6 adds the last two), in each locale's words.
const PROMISE = {
  'en-US': /support (must|can|will) (replace|put|restore)|(ask|contact|tell) support to (replace|put|restore)/i,
  'fr-FR':
    /support (doit|peut|va) (la |le )?(remplacer|remettre|restaurer)|demandez au support de (la |le )?(remplacer|remettre|restaurer)|support pour (la |le )?(remplacer|remettre|restaurer)/i,
  'ar-SA': /يستبدله الدعم|يجب أن يستبدله|اطلب من الدعم (استبداله|إعادته)|الدعم إعادته|الدعم لاستعادة/,
  'de-DE': /Support muss ihn|Support kann ihn|Bitten Sie den Support, ihn|Support, um den \S*schlüssel wiederherzustellen/i,
  'es-ES':
    /soporte (debe|puede) (sustituirla|reponerla|restaurarla)|pida a soporte que la (sustituya|reponga|restaure)|soporte para restaurar/i,
  'ja-JP': /サポートが.*交換|交換をサポートに依頼|サポートに戻してもらい|復元をサポートに依頼/,
  'pt-BR':
    /suporte (precisa|pode) (substituí-la|recolocá-la|restaurá-la)|peça ao suporte para (substituí-la|recolocá-la|restaurá-la)|suporte para restaurar/i,
  'zh-Hans': /由支持将其更换|联系支持将其更换|让支持将其放回|联系支持恢复/,
}

const SHORT_EN =
  'A key that is set but shorter than 32 characters is kept by a restart. Setup makes a long key, so a short one means the stack .env was edited by hand: in a dev or lab checkout, put a key of at least 32 characters there and restart; on an appliance, contact Amastan support.'

function load(loc, ns) {
  return JSON.parse(readFileSync(join(localesDir, loc, `${ns}.json`), 'utf8'))
}

function get(obj, path) {
  return path.split('.').reduce((o, k) => (o && typeof o === 'object' ? o[k] : undefined), obj)
}

describe('W6-R round 5: a short signing key never promises a support replacement', () => {
  it('en-US texts, exact', () => {
    const inv = load('en-US', 'investigate')
    const sys = load('en-US', 'system')
    expect(get(inv, 'adminChanges.verifyUnsignedTodo')).toBe(
      `Restart the appliance: on start it adds a missing signing key by itself. ${SHORT_EN}`,
    )
    expect(get(sys, 'health.auditTrail.unsigned.todo')).toBe(
      `This appliance has no usable signing key. Restart the appliance: on start it adds a missing signing key by itself. ${SHORT_EN}`,
    )
    expect(get(sys, 'healthPage.auditSigningTooShort')).toBe(
      'The signing key is shorter than 32 characters, so admin changes are recorded but not signed: nobody can prove they were not edited. A restart keeps a key that is set. Setup makes a long key, so a short one means the stack .env was edited by hand: in a dev or lab checkout, put a key of at least 32 characters there and restart; on an appliance, contact Amastan support.',
    )
  })

  it.each(LOCALES)('%s: names Setup, the stack .env, 32 characters and Amastan support; no replacement promise', (loc) => {
    for (const [ns, key] of KEYS) {
      const text = get(load(loc, ns), key)
      const where = `${loc} ${ns}:${key}: ${text}`
      expect(typeof text, where).toBe('string')
      expect(text, where).toContain('Setup')
      expect(text, where).toContain('.env')
      expect(text, where).toContain('32')
      expect(text, where).toContain('Amastan')
      expect(PROMISE[loc].test(text), where).toBe(false)
      expect(PROMISE['en-US'].test(text), where).toBe(false)
    }
  })

  it.each(LOCALES)('%s: fr/ar and the others are written, not copied from en-US', (loc) => {
    if (loc === 'en-US') return
    for (const [ns, key] of KEYS) {
      expect(get(load(loc, ns), key)).not.toBe(get(load('en-US', ns), key))
    }
  })

  it.each(LOCALES)('%s: no locale string anywhere promises that support can replace the key', (loc) => {
    const offenders = []
    const walk = (o, path, ns) => {
      if (typeof o === 'string') {
        if (PROMISE[loc].test(o) || PROMISE['en-US'].test(o)) offenders.push(`${ns}:${path}`)
      } else if (o && typeof o === 'object') {
        for (const [k, v] of Object.entries(o)) walk(v, path ? `${path}.${k}` : k, ns)
      }
    }
    for (const file of readdirSync(join(localesDir, loc)).filter((f) => f.endsWith('.json'))) {
      const ns = file.replace(/\.json$/, '')
      walk(load(loc, ns), '', ns)
    }
    expect(offenders).toEqual([])
  })
})
