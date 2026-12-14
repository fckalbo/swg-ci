import { describe, expect, it } from 'vitest'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const localesDir = join(dirname(fileURLToPath(import.meta.url)), 'locales')
const ENTERPRISE_LICENSE_LIE = /enterprise license|licence d'entreprise|Unternehmenslizenz|licencia empresarial|licença empresarial|ترخيصًا مؤسسيًا|ترخيصًا مؤسسيًا نشطًا/i

describe('protect categories honesty (no false enterprise-licence gate)', () => {
  const locales = readdirSync(localesDir).filter((name) => !name.startsWith('.'))

  it('every locale that has categories.notLicensedDescription tells the edition truth', () => {
    const checked = []
    for (const locale of locales) {
      const path = join(localesDir, locale, 'protect.json')
      let json
      try {
        json = JSON.parse(readFileSync(path, 'utf8'))
      } catch {
        continue
      }
      const description = json?.categories?.notLicensedDescription
      const detail = json?.categories?.licenseRequiredDetail
      if (!description && !detail) continue
      checked.push(locale)
      if (description) {
        expect(description, `${locale} notLicensedDescription`).not.toMatch(ENTERPRISE_LICENSE_LIE)
        expect(description, `${locale} notLicensedDescription`).toMatch(/category_blocking|Community Lite|édition|Edition|edición|edição|إصدار/i)
      }
      if (detail) {
        expect(detail, `${locale} licenseRequiredDetail`).not.toMatch(ENTERPRISE_LICENSE_LIE)
      }
    }
    expect(checked.length).toBeGreaterThanOrEqual(8)
  })
})
