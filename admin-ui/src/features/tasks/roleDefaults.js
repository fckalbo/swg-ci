/** Role default filters for the Tasks place until W4-R (§4.3). */

/**
 * @param {string} role
 * @returns {{ states: string[], period: string, mine: boolean, kinds?: string[] | null }}
 */
export function defaultFiltersForRole(role) {
  switch (role) {
    case 'policy_editor':
      return { states: [], period: '7d', mine: true }
    case 'auditor':
      return { states: [], period: '30d', mine: false }
    case 'superadmin':
    case 'admin':
    default:
      return { states: ['running', 'failed'], period: '7d', mine: false }
  }
}
