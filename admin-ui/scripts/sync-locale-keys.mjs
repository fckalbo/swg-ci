#!/usr/bin/env node
/** Deep-merge en-US keys into every locale file (keeps existing translations). */
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const localesDir = path.join(__dirname, '../src/i18n/locales')
const masterPath = path.join(localesDir, 'en-US.json')
const master = JSON.parse(fs.readFileSync(masterPath, 'utf8'))

const LOCALE_FILES = ['ar-SA', 'fr-FR', 'de-DE', 'es-ES', 'pt-BR', 'ja-JP', 'zh-Hans']

function deepFill(base, overlay) {
  if (base === null || typeof base !== 'object' || Array.isArray(base)) {
    return overlay !== undefined ? overlay : base
  }
  const out = { ...base }
  for (const key of Object.keys(base)) {
    const oVal = overlay?.[key]
    if (typeof base[key] === 'object' && !Array.isArray(base[key])) {
      out[key] = deepFill(base[key], typeof oVal === 'object' ? oVal : {})
    } else if (oVal !== undefined && oVal !== '') {
      out[key] = oVal
    }
  }
  for (const key of Object.keys(overlay || {})) {
    if (!(key in out)) out[key] = overlay[key]
  }
  return out
}

for (const code of LOCALE_FILES) {
  const file = path.join(localesDir, `${code}.json`)
  let existing = {}
  if (fs.existsSync(file)) {
    existing = JSON.parse(fs.readFileSync(file, 'utf8'))
  }
  const merged = deepFill(master, existing)
  fs.writeFileSync(file, `${JSON.stringify(merged, null, 2)}\n`)
  console.log(`Updated ${code}.json`)
}
