import { describe, expect, it } from 'vitest'
import { LEGACY_REPORTS_REDIRECTS, REPORTS_PATHS, legacyReportsRedirect } from './redirects.js'

describe('reports legacy redirects', () => {
  it('maps every old URL from the coverage table', () => {
    expect(legacyReportsRedirect('/audit/bundle')).toBe(REPORTS_PATHS.auditEvidence)
    expect(legacyReportsRedirect('/integrations/log-export')).toBe(REPORTS_PATHS.siem)
    expect(legacyReportsRedirect('/security/webhooks')).toBe(REPORTS_PATHS.caseWebhooks)
    expect(legacyReportsRedirect('/analytics/shadow-it')).toBe(REPORTS_PATHS.unapprovedApps)
    expect(legacyReportsRedirect('/tools/rbi')).toBe(REPORTS_PATHS.safeBrowser)
  })

  it('does not redirect unknown paths', () => {
    expect(legacyReportsRedirect('/reports')).toBeNull()
  })

  it('covers all legacy keys', () => {
    expect(Object.keys(LEGACY_REPORTS_REDIRECTS).sort()).toEqual([
      '/analytics/shadow-it',
      '/audit/bundle',
      '/integrations/log-export',
      '/security/webhooks',
      '/tools/rbi',
    ])
  })
})
