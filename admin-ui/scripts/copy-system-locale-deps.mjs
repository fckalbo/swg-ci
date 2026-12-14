import fs from 'node:fs'
import path from 'node:path'

const langs = ['en-US', 'fr-FR', 'ar-SA']

function deepMerge(target, source) {
  for (const [k, v] of Object.entries(source)) {
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      if (!target[k] || typeof target[k] !== 'object') target[k] = {}
      deepMerge(target[k], v)
    } else target[k] = v
  }
  return target
}

for (const lang of langs) {
  const localeDir = path.join(import.meta.dirname, `../src/i18n/locales/${lang}`)
  const systemPath = path.join(localeDir, 'system.json')
  const system = JSON.parse(fs.readFileSync(systemPath, 'utf8'))
  const overview = JSON.parse(fs.readFileSync(path.join(localeDir, 'overview.json'), 'utf8'))
  const common = JSON.parse(fs.readFileSync(path.join(localeDir, 'common.json'), 'utf8'))
  if (overview.notifPrefs) deepMerge(system, { notifPrefs: overview.notifPrefs })
  if (common.preferences) deepMerge(system, { preferences: common.preferences })
  const notif = common.notifications || overview.notifications
  if (notif) deepMerge(system, { notifications: notif })
  const commonRoot = common.common || {}
  system.common = {
    ...(system.common || {}),
    emptyValue: commonRoot.emptyValue,
    notConfigured: commonRoot.notConfigured || 'Not configured',
    requestFailed: commonRoot.requestFailed,
    saving: commonRoot.saving || commonRoot.saving,
    success: commonRoot.success,
  }
  fs.writeFileSync(systemPath, `${JSON.stringify(system, null, 2)}\n`)
}
