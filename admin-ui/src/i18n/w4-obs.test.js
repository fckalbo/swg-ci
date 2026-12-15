/**
 * W4-OBS: applied signal, Health node facts, ready-since / images — locale key parity + bar copy.
 */
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import enCommon from './locales/en-US/common.json'
import frCommon from './locales/fr-FR/common.json'
import arCommon from './locales/ar-SA/common.json'
import enSystem from './locales/en-US/system.json'

const LOCALES_DIR = join(dirname(fileURLToPath(import.meta.url)), 'locales')
const EIGHT = ['en-US', 'fr-FR', 'ar-SA', 'de-DE', 'es-ES', 'ja-JP', 'pt-BR', 'zh-Hans']

function loadLocaleNs(lang, ns) {
  return JSON.parse(readFileSync(join(LOCALES_DIR, lang, `${ns}.json`), 'utf8'))
}

function flat(obj, prefix = '') {
  const out = {}
  for (const [k, v] of Object.entries(obj || {})) {
    const p = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) Object.assign(out, flat(v, p))
    else out[p] = String(v)
  }
  return out
}

const OBS_SHELL_KEYS = [
  'policyApplied',
  'policyAppliedOf',
  'policyAppliedTitle',
  'policyAppliedBody',
  'policyStateApplied',
  'policyStateBehind',
  'policyStateNotKnown',
]

const OBS_HEALTH_KEYS = [
  'nodeFactsTitle',
  'nodeFactsHint',
  'factVersion',
  'factEncryption',
  'factClock',
  'factLastBackup',
  'factNotKnown',
  'encryptionOn',
  'encryptionOff',
  'clockSynced',
  'clockNotSynced',
  'readySince',
  'imagesLoaded',
  'imagesLoadedLabel',
  'policyAppliedTitle',
]

describe('W4-OBS shell applied keys (eight locales)', () => {
  it('has Policy applied keys with EN/FR/AR wording from the spec', () => {
    for (const lang of EIGHT) {
      const shell = loadLocaleNs(lang, 'common').shell || {}
      for (const k of OBS_SHELL_KEYS) {
        expect(String(shell[k] || ''), `${lang}.shell.${k}`).toBeTruthy()
      }
    }
    expect(enCommon.shell.policyApplied).toMatch(/Policy applied/i)
    expect(frCommon.shell.policyApplied).toMatch(/Politique appliquée|appliqu/i)
    expect(arCommon.shell.policyApplied).toBeTruthy()
    expect(enCommon.shell.policyAppliedOf).toMatch(/\{\{applied\}\}/)
    expect(enCommon.shell.policyAppliedOf).toMatch(/\{\{total\}\}/)
    expect(enCommon.shell.policyStateNotKnown).toMatch(/not known/i)
  })

  it('GatewaySyncStatus shows applied next to gateways up (keeps both)', () => {
    const src = readFileSync(
      join(dirname(fileURLToPath(import.meta.url)), '../app/GatewaySyncStatus.jsx'),
      'utf8',
    )
    expect(src).toMatch(/shell\.policyApplied/)
    expect(src).toMatch(/shell\.gatewaysHealthy|shell\.gatewaysUp/)
    expect(src).toMatch(/policy_applied|policyApplied/)
    // Must not merge health and applied into one word
    expect(src).not.toMatch(/gatewaysInSync/)
  })
})

describe('W4-OBS Health page facts (eight locales)', () => {
  it('healthPage node-fact keys exist in all eight locales', () => {
    const enKeys = flat(enSystem.healthPage || {})
    for (const k of OBS_HEALTH_KEYS) {
      expect(enKeys[`healthPage.${k}`] || enSystem.healthPage?.[k] || enKeys[k], k).toBeTruthy()
    }
    for (const lang of EIGHT) {
      const hp = loadLocaleNs(lang, 'system').healthPage || {}
      for (const k of OBS_HEALTH_KEYS) {
        expect(String(hp[k] || ''), `${lang}.healthPage.${k}`).toBeTruthy()
      }
    }
    expect(enSystem.healthPage.factNotKnown).toMatch(/not known/i)
    expect(enSystem.healthPage.imagesLoaded).toMatch(/\{\{loaded\}\}/)
    expect(enSystem.healthPage.imagesLoaded).toMatch(/\{\{total\}\}/)
    // P2: stamp is first edge_ready only — label must not claim full-stack readiness
    expect(enSystem.healthPage.readySince).toMatch(/Proxy ready since/i)
    expect(enSystem.healthPage.readySince).not.toBe('Ready since')
  })

  it('HealthPage renders node facts and ready-since / images', () => {
    const src = readFileSync(
      join(dirname(fileURLToPath(import.meta.url)), '../features/system/health/HealthPage.jsx'),
      'utf8',
    )
    expect(src).toMatch(/node_facts|nodeFacts/)
    expect(src).toMatch(/ready_since|readySince/)
    expect(src).toMatch(/images_loaded|imagesLoaded/)
    expect(src).toMatch(/factNotKnown/)
  })
})
