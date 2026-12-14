import { describe, expect, it } from 'vitest'
import enPeople from './locales/en-US/people.json'
import frCommon from './locales/fr-FR/common.json'
import enCommon from './locales/en-US/common.json'
import arCommon from './locales/ar-SA/common.json'
import frPeople from './locales/fr-FR/people.json'
import arPeople from './locales/ar-SA/people.json'

function flat(obj, prefix = '') {
  /** @type {Record<string, string>} */
  const out = {}
  for (const [k, v] of Object.entries(obj || {})) {
    const p = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) Object.assign(out, flat(v, p))
    else out[p] = String(v)
  }
  return out
}

/** Engineer-facing tokens that must not appear in owned customer copy (P-e). */
const ENGINEER_NOTE_RE = /sidecar|ADMIN_SESSION_COOKIE|\bBootstrap\b|side-car|التشغيل الجانبي/i

describe('C4 copy honesty (F-155, F-051 fr/ar, P-e)', () => {
  it('directory texts say two-step for the console and identity-provider MFA for the IdP (F-155)', () => {
    const paths = [
      'identity.subtitle',
      'identity.honestyScope',
      'identity.connection.upnBody',
      'identity.ldap.pageHint',
      'identity.ldap.defaultHonesty',
    ]
    const en = flat(enPeople)
    for (const path of paths) {
      const v = en[path] || ''
      expect(v, path).toBeTruthy()
      // Bare "MFA" without "identity provider" means the console's second step — forbidden.
      if (/\bMFA\b/i.test(v)) {
        expect(v, `${path} mentions MFA without naming the identity provider`).toMatch(
          /identity provider'?s? MFA|IdP MFA|your identity provider/i,
        )
      }
      expect(v, `${path} must not call console two-step "MFA" alone`).not.toMatch(
        /does not replace enterprise SSO or MFA(?! for)/i,
      )
    }
    expect(en['identity.subtitle']).toMatch(/identity provider'?s MFA|your identity provider'?s MFA/i)
  })

  it('French product name stays Amastan (Karim job 8)', () => {
    expect(frCommon.app?.name).toBe('Amastan')
    expect(frCommon.app?.name).not.toMatch(/AI AMASTAN/i)
  })

  it('French and Arabic sign-in subtitle use Amastan brand (F-051)', () => {
    expect(frCommon.auth?.signInSubtitle || '').toMatch(/Amastan/i)
    expect(frCommon.auth?.signInSubtitle || '').not.toMatch(/AI AMASTAN/i)
    expect(arCommon.auth?.signInSubtitle || '').toMatch(/Amastan|أماستان/i)
    expect(arCommon.auth?.signInSubtitle || '').not.toMatch(/AI AMASTAN/i)
  })

  it('preferences copy does not ship the developer "sidecar" note (P-e)', () => {
    expect(enCommon.preferences?.consoleDescription || '').not.toMatch(/sidecar/i)
    expect(enCommon.preferences?.consoleDescription || '').toMatch(/account|signed-in|your/i)
  })

  it('owned en/fr/ar people + common have no sidecar/cookie/Bootstrap engineer notes (P-e)', () => {
    const packs = [
      ['en-US people', enPeople],
      ['fr-FR people', frPeople],
      ['ar-SA people', arPeople],
      ['en-US common', enCommon],
      ['fr-FR common', frCommon],
      ['ar-SA common', arCommon],
    ]
    for (const [label, data] of packs) {
      const values = Object.values(flat(data))
      for (const v of values) {
        expect(v, `${label}: ${v.slice(0, 80)}`).not.toMatch(ENGINEER_NOTE_RE)
      }
    }
  })

  it('French and Arabic directory honesty avoid bare MFA for the console (F-155)', () => {
    for (const [lang, data] of [
      ['fr', frPeople],
      ['ar', arPeople],
    ]) {
      const sub = data?.identity?.subtitle || ''
      expect(sub, lang).toBeTruthy()
      // Must distinguish IdP MFA / two-step; must not end with bare "ni la MFA" / "ولا MFA" alone as console claim.
      if (/MFA/i.test(sub)) {
        expect(sub, lang).toMatch(/fournisseur|identité|identity|موفّر|هوية|IdP|provider/i)
      }
    }
  })
})
