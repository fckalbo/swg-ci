import { describe, expect, it } from 'vitest'
import { systemRedirectTarget } from './redirects.js'

describe('systemRedirectTarget', () => {
  const cases = [
    ['/settings', 'view=billing', '/settings/licence'],
    ['/settings/billing', '', '/settings/licence'],
    ['/billing', '', '/settings/licence'],
    ['/settings', 'view=notifications', '/alerts?tab=how-often'],
    ['/settings', 'view=network', '/network'],
    ['/settings', 'view=remote', '/settings/remote-access'],
    ['/settings', 'view=email', '/settings/email'],
    ['/preferences', '', '/settings/appearance'],
    ['/notifications', '', '/alerts'],
    ['/system-health', '', '/health'],
  ]
  it.each(cases)('maps %s?%s → %s', (path, search, target) => {
    expect(systemRedirectTarget(path, search)).toBe(target)
  })
})
