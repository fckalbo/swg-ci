#!/usr/bin/env node
/**
 * Applies hand-maintained locale overrides only — never copies English from en-US.
 */
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const localesDir = path.join(__dirname, '../src/i18n/locales')

function setPath(obj, dotted, value) {
  const parts = dotted.split('.')
  let cur = obj
  for (let i = 0; i < parts.length - 1; i++) {
    if (!cur[parts[i]] || typeof cur[parts[i]] !== 'object') cur[parts[i]] = {}
    cur = cur[parts[i]]
  }
  cur[parts[parts.length - 1]] = value
}

function apply(code, overridesFile) {
  const targetPath = path.join(localesDir, code, 'protect.json')
  const target = JSON.parse(fs.readFileSync(targetPath, 'utf8'))
  const overrides = JSON.parse(fs.readFileSync(overridesFile, 'utf8'))
  for (const [key, val] of Object.entries(overrides)) {
    setPath(target, key, val)
  }
  fs.writeFileSync(targetPath, `${JSON.stringify(target, null, 2)}\n`)
}

apply('fr-FR', path.join(__dirname, 'protect-overrides.fr.json'))
apply('ar-SA', path.join(__dirname, 'protect-overrides.ar.json'))
console.log('Applied protect locale overrides (no English copy).')
