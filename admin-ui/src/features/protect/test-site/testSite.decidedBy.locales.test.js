/**
 * P1: every locale that has testSite.decidedBy.* also has would_be_checked_by_ai.
 */
import { describe, expect, it } from 'vitest'
import { readdirSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const localesRoot = join(dirname(fileURLToPath(import.meta.url)), '../../../i18n/locales')

describe('testSite.decidedBy locales', () => {
  it('includes would_be_checked_by_ai wherever other decidedBy keys exist', () => {
    const langs = readdirSync(localesRoot).filter((n) => !n.startsWith('.'))
    expect(langs.length).toBeGreaterThanOrEqual(8)
    for (const lang of langs) {
      const raw = readFileSync(join(localesRoot, lang, 'protect.json'), 'utf8')
      const json = JSON.parse(raw)
      const decided = json?.testSite?.decidedBy
      if (!decided || typeof decided !== 'object') continue
      expect(decided, lang).toHaveProperty('default_allow')
      expect(decided, lang).toHaveProperty('would_be_checked_by_ai')
      expect(String(decided.would_be_checked_by_ai).length, lang).toBeGreaterThan(0)
    }
  })
})
