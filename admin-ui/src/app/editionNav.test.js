import { describe, expect, it } from 'vitest'
import { editionModuleCheck, editionModuleState, modulesOn } from './editionModules.js'
import { visibleSections } from './navConfig.js'

const ALL_OFF = {
  core: true,
  'ai-edge': false,
  'ai-heavy': false,
  rbi: false,
  filescan: false,
  dlp: false,
  casb: false,
  mail: false,
  dns: false,
  ztna: false,
  onestory: false,
  soar: false,
  genai_report: false,
  obs_full: false,
  ai_guard: false,
}

/** GET /admin/edition answers for the two shipped packs (config/modules/registry.yaml pack_defaults). */
export const LITE = { edition: 'lite', name: 'Amastan Lite', max_users: 25, modules: { ...ALL_OFF, rbi: true }, modules_available: { ai_guard: false } }
export const COMMUNITY = {
  edition: 'community',
  name: 'Amastan Community',
  max_users: 25,
  modules: {
    ...ALL_OFF,
    rbi: true,
    'ai-edge': true,
    filescan: true,
    dlp: true,
    casb: true,
    mail: true,
    onestory: true,
  },
  modules_available: { ai_guard: true },
}

const superadmin = { isSuperadmin: true, isAdmin: true, canAuditRead: true, canPolicyEdit: true }

/** Visible rail as "Section: page, page" lines, advanced tools shown. */
function rail(edition) {
  // W8 console switch: the rail shows the W8 entries only for consoleW8 === true (AppLayout passes it).
  const access = { ...superadmin, moduleState: editionModuleState(edition), consoleW8: true }
  return visibleSections(access, { advanced: true }).map(({ section, items }) =>
    [section.fallback, ...items.map((item) => item.fallback)].join(' | '),
  )
}

describe('edition navigation', () => {
  it('Lite shows core and safe browser pages only; App access is Physical access only', () => {
    expect(rail(LITE)).toEqual([
      'Overview | Your dashboard | Role views | Wallboard',
      'Protect web | Rules | Test a site | Block appeals | Website categories | Sector packs | Phishing warnings | Readable rules',
      'People & devices | Directory | Groups | Computers (Windows agent) | Admin users',
      'App access | Physical access',
      'Investigate | Activity | Safe browser sessions | Admin changes',
      'Reports | Reports | Audit evidence | Send to SIEM',
      'System | Service status | Tasks | Certificates | Network | Policy backup | Updates | Alerts | Settings | Logs | About this edition | Scripts | Threat intel feeds | Proxy compliance | Runbooks',
    ])
  })

  it('Community adds mail, file scanning, cloud apps, cases, data leaks and case webhooks', () => {
    expect(rail(COMMUNITY)).toEqual([
      'Overview | Your dashboard | Role views | Wallboard',
      'Protect web | Rules | Test a site | Block appeals | Website categories | Sector packs | Email links | File scanning | Phishing warnings | Readable rules | AI tools | AI rules | AI proof',
      'People & devices | Directory | Groups | Computers (Windows agent) | Admin users',
      'App access | Cloud apps | Cloud app rules | Physical access',
      'Investigate | Activity | Cases | Data leaks (DLP) | Unapproved apps | Safe browser sessions | Admin changes',
      'Reports | Reports | Audit evidence | Send to SIEM | Case webhooks',
      'System | Service status | Tasks | Certificates | Network | Policy backup | Updates | Alerts | Settings | Logs | About this edition | Scripts | Threat intel feeds | Proxy compliance | Runbooks',
    ])
  })

  it('fails open: no edition answer hides nothing', () => {
    const lines = rail(null)
    expect(lines.find((line) => line.startsWith('App access'))).toBe(
      'App access | Internal apps | Cloud apps | Who can reach what | Cloud app rules | Physical access',
    )
    expect(lines.at(-1)).toContain('Honesty gates')
    expect(lines.at(-1)).toContain('Optional packs')
    expect(lines.join('\n')).toContain('DNS blocking')
  })

  it('keeps internal tools for non-free builds and lists modules that are on', () => {
    const ha = { edition: 'other', name: 'Amastan', modules: { ...COMMUNITY.modules, dns: true } }
    const check = editionModuleCheck(ha)
    expect(check('internal')).toBe(true)
    expect(check('dns')).toBe(true)
    expect(check('ztna')).toBe(false)
    expect(check('not-in-registry')).toBe(true)
    expect(editionModuleCheck(LITE)('internal')).toBe(false)
    expect(modulesOn(LITE.modules)).toEqual(['core', 'rbi'])
    expect(modulesOn(COMMUNITY.modules)).toEqual(['core', 'rbi', 'ai-edge', 'filescan', 'dlp', 'casb', 'mail', 'onestory'])
  })
})
