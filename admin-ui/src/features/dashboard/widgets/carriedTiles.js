/**
 * W8C-4 round 2: widgets that carry a role-view tile into the role defaults (spec §1 "Role views" row).
 * The widget draws the tile's own value (role-views/formatTileValue.js) under the tile's own title
 * (views.json `tiles.<id>.title`), so nothing an operator saw on the role view changes meaning.
 * The full carried / retired list is features/dashboard/roleViewParity.test.js.
 */
export const CARRIED_TILE = {
  'errors.runtime': 'noc.errors',
  'probe.latency': 'noc.latency',
  'dns.status': 'noc.dns',
  'siem.export': 'systems.siem',
  'services.detail': 'systems.details',
  'system.version': 'systems.about',
  'backups.list': 'systems.backups',
  'audit.changes': 'auditor.adminChanges',
  'audit.evidence': 'auditor.evidence',
  'admins.roles': 'auditor.roles',
}
