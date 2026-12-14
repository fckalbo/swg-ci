import fs from 'node:fs'
import path from 'node:path'

const langs = ['fr-FR', 'ar-SA']
const en = JSON.parse(fs.readFileSync(path.join(import.meta.dirname, '../src/i18n/locales/en-US/system.json'), 'utf8'))

function deepMergeMissing(target, source) {
  for (const [k, v] of Object.entries(source)) {
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      if (!target[k] || typeof target[k] !== 'object') target[k] = {}
      deepMergeMissing(target[k], v)
    } else if (target[k] == null || target[k] === '') target[k] = v
  }
}

for (const lang of langs) {
  const p = path.join(import.meta.dirname, `../src/i18n/locales/${lang}/system.json`)
  const data = JSON.parse(fs.readFileSync(p, 'utf8'))
  if (en.billing) {
    if (!data.billing) data.billing = {}
    deepMergeMissing(data.billing, en.billing)
  }
  if (en.health) {
    if (!data.health) data.health = {}
    deepMergeMissing(data.health, en.health)
  }
  fs.writeFileSync(p, `${JSON.stringify(data, null, 2)}\n`)
}
