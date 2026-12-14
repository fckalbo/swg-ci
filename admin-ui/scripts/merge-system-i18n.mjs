import fs from 'node:fs'
import path from 'node:path'

const langs = ['en-US', 'fr-FR', 'ar-SA']
const patch = JSON.parse(fs.readFileSync(path.join(import.meta.dirname, 'system-i18n-patch.json'), 'utf8'))

function deepMerge(target, source) {
  for (const [k, v] of Object.entries(source)) {
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      if (!target[k] || typeof target[k] !== 'object') target[k] = {}
      deepMerge(target[k], v)
    } else {
      target[k] = v
    }
  }
  return target
}

for (const lang of langs) {
  const p = path.join(import.meta.dirname, `../src/i18n/locales/${lang}/system.json`)
  const data = JSON.parse(fs.readFileSync(p, 'utf8'))
  const chunk = patch[lang] || patch['en-US']
  fs.writeFileSync(p, `${JSON.stringify(deepMerge(data, chunk), null, 2)}\n`)
}
