/**
 * W4-P r2: honesty for everyone-rules, 7-day approvals, team-rules not enforced.
 * CTO: option (d) + stored-not-enforced; approve body must not say "blocked again";
 * toast shows real expires_at; reporting identity join out; §3 keys only.
 */
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '../..')
const LOCALES_DIR = join(dirname(fileURLToPath(import.meta.url)), 'locales')
const EIGHT = ['en-US', 'fr-FR', 'ar-SA', 'de-DE', 'es-ES', 'ja-JP', 'pt-BR', 'zh-Hans']

function loadLocaleNs(lang, ns) {
  return JSON.parse(readFileSync(join(LOCALES_DIR, lang, `${ns}.json`), 'utf8'))
}

/** @param {Record<string, unknown>} obj @param {string} path */
function getPath(obj, path) {
  return path.split('.').reduce((acc, key) => (acc == null ? undefined : acc[key]), obj)
}

describe('W4-P §3 EN contract (CTO-corrected)', () => {
  it('rules / categories everyone + note-not-scope', () => {
    const en = loadLocaleNs('en-US', 'protect')
    expect(en.rules.appliesToEveryone).toBe(
      'Applies to everyone who uses this gateway. There is no per-person or per-group web rule yet.',
    )
    expect(en.rules.noteNotScope).toBe('This note does not limit who gets access.')
    expect(en.categories.appliesToEveryone).toBe(
      'Turning a category on or off applies to everyone who uses this gateway.',
    )
  })

  it('access approve copy: everyone + 7 days, no "blocked again"; toast uses expiresAt', () => {
    const en = loadLocaleNs('en-US', 'protect')
    expect(en.access.approveConfirmTitle).toBe('Allow this site for everyone?')
    expect(en.access.approveConfirmBody).toBe(
      'Allows this site for everyone who uses the gateway for 7 days. After that the site follows your normal rules again.',
    )
    expect(en.access.approveConfirmBody).not.toMatch(/blocked again/i)
    expect(en.access.approvedToast).toMatch(/\{\{expiresAt\}\}/)
    expect(en.access.approvedToast).toMatch(/everyone/i)
    expect(en.access.approvalExpiryHonesty).toBe(
      'Decisions here apply to everyone who uses the gateway, not only the person who asked. Single-site allows are time-limited; approved patterns stay until you remove them.',
    )
    expect(en.access.approvalExpiryHonesty).not.toMatch(/last 7 days and apply to everyone/i)
    expect(en.access.approvePatternConfirmBody).toMatch(/permanent/i)
    expect(en.access.approvePatternConfirmBody).toMatch(/everyone/i)
    expect(en.access.patternApprovedToast).toMatch(/permanent/i)
    expect(en.access.patternApprovedToast).toMatch(/everyone/i)
  })

  it('team rules not-enforced key (people.identity)', () => {
    const en = loadLocaleNs('en-US', 'people')
    expect(en.identity.teamRulesNotEnforced).toBe(
      'Saved for later. These group actions are not applied to web browsing on this appliance yet.',
    )
  })
})

describe('W4-P §3 keys in all eight locales', () => {
  const protectPaths = [
    'rules.appliesToEveryone',
    'rules.noteNotScope',
    'categories.appliesToEveryone',
    'access.approveConfirmTitle',
    'access.approveConfirmBody',
    'access.approvedToast',
    'access.approvalExpiryHonesty',
    'access.approvePatternConfirmBody',
    'access.patternApprovedToast',
  ]

  it.each(protectPaths)('%s present and non-empty in all eight', (path) => {
    for (const lang of EIGHT) {
      const val = getPath(loadLocaleNs(lang, 'protect'), path)
      expect(String(val || ''), `${lang} ${path}`).toBeTruthy()
    }
  })

  it('identity.teamRulesNotEnforced in all eight people.json', () => {
    for (const lang of EIGHT) {
      const val = getPath(loadLocaleNs(lang, 'people'), 'identity.teamRulesNotEnforced')
      expect(String(val || ''), lang).toBeTruthy()
    }
  })

  it('approveConfirmBody never says "blocked again" in any locale', () => {
    for (const lang of EIGHT) {
      const body = String(getPath(loadLocaleNs(lang, 'protect'), 'access.approveConfirmBody') || '')
      expect(body, lang).not.toMatch(/blocked again/i)
      expect(body, lang).not.toMatch(/bloqué(?:e)? à nouveau/i)
    }
  })

  it('approvedToast interpolates expiresAt in all eight', () => {
    for (const lang of EIGHT) {
      const toast = String(getPath(loadLocaleNs(lang, 'protect'), 'access.approvedToast') || '')
      expect(toast, lang).toMatch(/\{\{expiresAt\}\}/)
    }
  })
})

describe('W4-P UI wiring (source greps)', () => {
  it('AccessRequestsPage uses honesty keys and formats toast from response expires_at', () => {
    const src = readFileSync(
      join(ROOT, 'src/features/protect/access-requests/AccessRequestsPage.jsx'),
      'utf8',
    )
    expect(src).toMatch(/access\.approveConfirmTitle/)
    expect(src).toMatch(/access\.approveConfirmBody/)
    expect(src).toMatch(/access\.approvalExpiryHonesty/)
    expect(src).toMatch(/access\.approvedToast/)
    expect(src).toMatch(/expires_at/)
    expect(src).toMatch(/expiresAt/)
    expect(src).toMatch(/formatDateTime/)
  })

  it('RulesPage surfaces appliesToEveryone and noteNotScope', () => {
    const src = readFileSync(join(ROOT, 'src/features/protect/rules/RulesPage.jsx'), 'utf8')
    expect(src).toMatch(/rules\.appliesToEveryone/)
    expect(src).toMatch(/rules\.noteNotScope/)
  })

  it('CategoriesPage surfaces appliesToEveryone', () => {
    const src = readFileSync(join(ROOT, 'src/features/protect/categories/CategoriesPage.jsx'), 'utf8')
    expect(src).toMatch(/categories\.appliesToEveryone/)
  })

  it('DirectoryPage surfaces identity.teamRulesNotEnforced', () => {
    const src = readFileSync(join(ROOT, 'src/features/people/directory/DirectoryPage.jsx'), 'utf8')
    expect(src).toMatch(/identity\.teamRulesNotEnforced/)
  })
})

describe('W4-P docs honesty (directory-ldap-ldaps)', () => {
  // PUBLIC CI COPY ONLY (fckalbo/swg-ci): docs/ is deliberately not published, so this file is absent here.
  // The same two assertions run on the private tree (CTO, every Wave 4a step that carries this test; ledger).
  it.skip('says team web rules are saved/not applied, not live web policy [public copy: docs/ not published]', () => {
    const doc = readFileSync(join(ROOT, '../docs/deploy/directory-ldap-ldaps.md'), 'utf8')
    expect(doc).toMatch(/saved,? not applied|not applied to web|stored.? not (?:applied|enforced)/i)
    // Pre-fix over-claim (lines ~47-49): "so a directory group gets allow|block|monitor for web policy"
    expect(doc).not.toMatch(/directory group gets allow\|block\|monitor for web policy/i)
  })
})

describe('W4-P no activity reporting-join keys (CTO: join OUT)', () => {
  it('does not add activity.identityUnknown / identityShared under protect', () => {
    for (const lang of EIGHT) {
      const protect = loadLocaleNs(lang, 'protect')
      expect(protect.activity?.identityUnknown, lang).toBeUndefined()
      expect(protect.activity?.identityShared, lang).toBeUndefined()
    }
  })
})
