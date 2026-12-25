import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

// RULING (CTO) W8 STALE I18N GENERATOR: the console reads src/i18n/locales/<locale>/<namespace>.json.
// A file directly under locales/ (the stale scripts/generate-i18n.mjs writes locales/<code>.json; its
// removal is held, RULING (CTO) GENERATOR REMOVAL vs SCAN) is never loaded and would hide a
// translation. Nothing may sit there but the locale folders.
const LOCALES_DIR = path.join(import.meta.dirname, 'locales')
const LOCALES = ['ar-SA', 'de-DE', 'en-US', 'es-ES', 'fr-FR', 'ja-JP', 'pt-BR', 'zh-Hans']

/** @param {{ name: string, isDir: boolean }[]} entries @returns {string[]} */
export function layoutProblems(entries) {
  const out = []
  for (const e of entries) {
    if (!e.isDir) out.push(`${e.name}: a file directly under locales/`)
    else if (!LOCALES.includes(e.name)) out.push(`${e.name}/: not a known locale folder`)
  }
  const dirs = new Set(entries.filter((e) => e.isDir).map((e) => e.name))
  for (const l of LOCALES) if (!dirs.has(l)) out.push(`${l}/: missing`)
  return out.sort()
}

describe('locales folder layout', () => {
  it('holds only the locale folders', () => {
    const entries = fs.readdirSync(LOCALES_DIR, { withFileTypes: true }).map((d) => ({ name: d.name, isDir: d.isDirectory() }))
    expect(layoutProblems(entries)).toEqual([])
  })

  it('fails on a stray file, an unknown folder or a missing locale (proof the check can fail)', () => {
    const good = LOCALES.map((name) => ({ name, isDir: true }))
    expect(layoutProblems(good)).toEqual([])
    expect(layoutProblems([...good, { name: 'en-US.json', isDir: false }])).toEqual(['en-US.json: a file directly under locales/'])
    expect(layoutProblems([...good, { name: 'it-IT', isDir: true }])).toEqual(['it-IT/: not a known locale folder'])
    expect(layoutProblems(good.slice(1))).toEqual(['ar-SA/: missing'])
  })
})
