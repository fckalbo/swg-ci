import { describe, expect, it } from 'vitest'
import { readFileSync, existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const locales = ['en-US', 'fr-FR', 'ar-SA', 'de-DE', 'es-ES', 'ja-JP', 'pt-BR', 'zh-Hans']

function load(locale) {
  const path = join(here, 'locales', locale, 'computers.json')
  if (!existsSync(path)) return null
  return JSON.parse(readFileSync(path, 'utf8'))
}

describe('F-191 gatewayProfile.* in all eight locales', () => {
  it('every locale ships computers.json with gatewayProfile keys', () => {
    const en = load('en-US')
    expect(en?.gatewayProfile).toBeTruthy()
    const enKeys = Object.keys(en.gatewayProfile).sort()
    for (const locale of locales) {
      const data = load(locale)
      expect(data, `${locale}/computers.json missing`).toBeTruthy()
      expect(Object.keys(data.gatewayProfile || {}).sort(), locale).toEqual(enKeys)
    }
  })
})
