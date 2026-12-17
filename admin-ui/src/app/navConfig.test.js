import { describe, expect, it } from 'vitest'
import { editionModuleState } from './editionModules.js'
import { NAV_SECTIONS, activeItem, breadcrumbFor, pathMatches, roleLabelKey, visibleItems } from './navConfig.js'

const fullAccess = {
  isSuperadmin: true,
  isAdmin: true,
  canAuditRead: true,
  canPolicyEdit: true,
}

describe('navConfig', () => {
  it('has the seven sections and no eighth heading', () => {
    expect(NAV_SECTIONS.map((section) => section.id)).toEqual([
      'overview',
      'protect',
      'people',
      'apps',
      'investigate',
      'reports',
      'system',
    ])
  })

  it('keeps every previous menu route, including advanced tools', () => {
    const paths = NAV_SECTIONS.flatMap((section) => visibleItems(section.items, fullAccess, { advanced: true }).map((item) => item.to))
    if (NAV_SECTIONS[0].to) paths.unshift(NAV_SECTIONS[0].to)
    for (const path of [
      '/',
      '/rules',
      '/test-site',
      '/access-requests',
      '/categories',
      '/sector-packs',
      '/email-links',
      '/protect/file-scanning',
      '/protect/dns-blocking',
      '/protect/phishing',
      '/protect/readable-rules',
      '/directory',
      '/groups',
      '/computers',
      '/admins',
      '/apps/internal',
      '/apps/cloud',
      '/apps/who-can-reach-what',
      '/apps/cloud-rules',
      '/activity',
      '/cases',
      '/data-leaks',
      '/investigate/unapproved-apps',
      '/investigate/safe-browser',
      '/admin-changes',
      '/reports',
      '/reports/audit-evidence',
      '/reports/siem',
      '/reports/case-webhooks',
      '/health',
      '/certificates',
      '/network',
      '/backup',
      '/updates',
      '/alerts',
      '/settings',
      '/logs',
      '/advanced/honesty',
      '/advanced/scripts',
      '/advanced/intel',
      '/advanced/proxy-compliance',
      '/advanced/packs',
      '/advanced/sites',
      '/advanced/runbooks',
    ]) {
      expect(paths).toContain(path)
    }
    expect(paths).not.toContain('/security/saas-posture')
  })

  it('hides advanced tools until they are asked for', () => {
    const protect = NAV_SECTIONS.find((section) => section.id === 'protect')
    const system = NAV_SECTIONS.find((section) => section.id === 'system')
    const everyday = visibleItems(system.items, fullAccess, { advanced: false }).map((item) => item.to)
    expect(everyday).toContain('/logs')
    expect(everyday).not.toContain('/advanced/honesty')
    expect(visibleItems(system.items, fullAccess, { advanced: false, pathname: '/advanced/honesty' }).map((item) => item.to)).toContain(
      '/advanced/honesty',
    )
    expect(protect.items.map((item) => item.to)[1]).toBe('/test-site')
    const categories = protect.items.find((item) => item.to === '/categories')
    expect(categories.module).toBe('')
    expect('entitled' in categories).toBe(false)
  })

  it('orders Investigate the way the coverage table does', () => {
    const investigate = NAV_SECTIONS.find((section) => section.id === 'investigate')
    expect(investigate.items.map((item) => item.to)).toEqual([
      '/activity',
      '/cases',
      '/data-leaks',
      '/investigate/unapproved-apps',
      '/investigate/safe-browser',
      '/admin-changes',
    ])
    expect(investigate.items.find((item) => item.to === '/cases').badge).toBe('cases')
  })

  it('picks the longest matching crumb', () => {
    expect(pathMatches('/categories', '/rules')).toBe(false)
    expect(activeItem('/categories').item.to).toBe('/categories')
    expect(activeItem('/').section.id).toBe('overview')
    expect(breadcrumbFor('/rules').map((crumb) => crumb.fallback)).toEqual(['Protect web', 'Rules'])
    expect(breadcrumbFor('/alerts').map((crumb) => crumb.fallback)).toEqual(['System', 'Alerts'])
    expect(activeItem('/computers/abc/software').item.to).toBe('/computers')
  })

  it('names the signed-in role', () => {
    expect(roleLabelKey(fullAccess)).toBe('shell.roleSuperadmin')
    expect(roleLabelKey({ ...fullAccess, isSuperadmin: false, isAdmin: false, canPolicyEdit: true, canAuditRead: false })).toBe('shell.rolePolicyEditor')
    expect(
      roleLabelKey({
        isSuperadmin: false,
        isAdmin: false,
        canPolicyEdit: false,
        canAuditRead: false,
        isSocAnalyst: true,
      }),
    ).toBe('shell.roleSocAnalyst')
  })

  it('AI items show on Community when off and hide on Lite', () => {
    const protect = NAV_SECTIONS.find((section) => section.id === 'protect')
    const paths = (data) =>
      visibleItems(protect.items, { ...fullAccess, moduleState: editionModuleState(data) }).map((item) => item.to)
    const AI = ['/ai/tools', '/ai/rules', '/ai/proof']
    const off = paths({ edition: 'community', modules: { ai_guard: false }, modules_available: { ai_guard: true } })
    const on = paths({ edition: 'community', modules: { ai_guard: true }, modules_available: { ai_guard: true } })
    const lite = paths({ edition: 'lite', modules: { ai_guard: false }, modules_available: { ai_guard: false } })
    for (const path of AI) {
      expect(off).toContain(path)
      expect(on).toContain(path)
      expect(lite).not.toContain(path)
    }
    const labels = protect.items.filter((item) => AI.includes(item.to)).map((item) => item.fallback)
    expect(labels).toEqual(['AI tools', 'AI rules', 'AI proof'])
  })
})
