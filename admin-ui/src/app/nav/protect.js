import { admin, appealsView, item, policy } from './item.js'

/** Protect web rail — canonical Ksar routes with stable ordering from the coverage table. */
export const protectItems = [
  item('/rules', 'nav2.rules', 'Rules', policy),
  // W3-C1: Test a site needs policy_editor+ (POST /admin/classify/test), not every signed-in role.
  item('/test-site', 'nav2.testSite', 'Test a site', (a) => a.canPolicyEdit),
  item('/access-requests', 'nav2.accessRequests', 'Access requests', appealsView),
  item('/categories', 'nav2.categories', 'Website categories', (a) => a.canPolicyEdit),
  item('/sector-packs', 'nav2.packs', 'Sector packs', policy),
  item('/email-links', 'nav2.emailLinks', 'Email links', admin, { module: 'mail' }),
  item('/protect/file-scanning', 'nav2.fileScan', 'File scanning', admin, { module: 'filescan' }),
  item('/protect/dns-blocking', 'nav2.dns', 'DNS blocking', admin, { module: 'dns' }),
  item('/protect/phishing', 'nav2.phish', 'Phishing warnings', admin),
  item('/protect/readable-rules', 'nav2.readableRules', 'Readable rules', policy),
  item('/ai/tools', 'ai.nav.tools', 'AI tools', policy, { module: 'ai_guard', showWhenOff: true }),
  item('/ai/rules', 'ai.nav.rules', 'AI rules', policy, { module: 'ai_guard', showWhenOff: true }),
  item('/ai/proof', 'ai.nav.proof', 'AI proof', policy, { module: 'ai_guard', showWhenOff: true }),
]

export const protectSection = {
  id: 'protect',
  labelKey: 'nav2.protect',
  fallback: 'Protect web',
  icon: 'protect',
  items: protectItems,
}
