#!/usr/bin/env node
/**
 * Validates protect.json locale parity (key sets) and strips legacy namespaces from en-US only.
 * Does NOT copy English into fr-FR or ar-SA — use apply-protect-locale-overrides.mjs for hand translations.
 */
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const localesDir = path.join(__dirname, '../src/i18n/locales')
const LEGACY = new Set(['policies', 'wildcards', 'appeals', 'emailSecurity', 'whitelistBulk', 'testUrl', 'policyPacks'])

function load(code) {
  return JSON.parse(fs.readFileSync(path.join(localesDir, code, 'protect.json'), 'utf8'))
}

function save(code, data) {
  fs.writeFileSync(path.join(localesDir, code, 'protect.json'), `${JSON.stringify(data, null, 2)}\n`)
}

function stripLegacy(obj) {
  for (const key of LEGACY) delete obj[key]
  return obj
}

function flatKeys(obj, prefix = '') {
  /** @type {Record<string, string>} */
  const out = {}
  for (const [k, v] of Object.entries(obj)) {
    const p = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) Object.assign(out, flatKeys(v, p))
    else out[p] = String(v)
  }
  return out
}

const en = stripLegacy(load('en-US'))
save('en-US', en)

const fe = flatKeys(en)
const ff = flatKeys(load('fr-FR'))
const fa = flatKeys(load('ar-SA'))

const missFr = Object.keys(fe).filter((k) => !(k in ff))
const missAr = Object.keys(fe).filter((k) => !(k in fa))
const extraFr = Object.keys(ff).filter((k) => !(k in fe))
const extraAr = Object.keys(fa).filter((k) => !(k in fa))

let ok = true
if (missFr.length || missAr.length) {
  console.error('Missing keys — fr:', missFr.length, missFr.slice(0, 5), 'ar:', missAr.length)
  ok = false
}
if (extraFr.length || extraAr.length) {
  console.warn('Extra locale keys (not in en):', extraFr.length, extraAr.length)
}
if (ok) {
  console.log('protect.json key parity OK:', Object.keys(fe).length, 'leaf keys (en reference)')
} else {
  process.exit(1)
}
