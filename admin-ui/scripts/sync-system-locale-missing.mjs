import fs from 'node:fs'
import path from 'node:path'

const langs = ['fr-FR', 'ar-SA']
const en = JSON.parse(fs.readFileSync(path.join(import.meta.dirname, '../src/i18n/locales/en-US/system.json'), 'utf8'))
const roots = ['billing', 'health', 'mailSettings', 'notifPrefs', 'notifications', 'preferences', 'common']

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
  for (const root of roots) {
    if (!en[root]) continue
    if (!data[root]) data[root] = {}
    deepMergeMissing(data[root], en[root])
  }
  fs.writeFileSync(p, `${JSON.stringify(data, null, 2)}\n`)
}
