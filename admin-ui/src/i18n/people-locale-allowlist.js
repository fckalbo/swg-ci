export const PEOPLE_LOCALE_KEY_ALLOWLIST = new Set([
  'adminUsers.page',
  'identity.ldap.preview',
  'identity.people.pageMeta',
  'signIn.mgmtFooter',
  'signIn.brandName',
  'access.groups.membersHint',
  'access.groups.sourceAd',
  'access.groups.sourceKeycloak',
  'access.groups.filter.ad',
  'access.groups.filter.keycloak',
  'identity.computers.colDns',
  'identity.ldap.dcHostPlaceholder',
  'identity.ldap.userClass',
  'identity.ldap.usernameAttr',
  'identity.windowsLogin.spnPlaceholder',
  'identity.windowsLogin.keytabMeta',
  'adminUsers.deleteConfirm',
  'adminUsers.deleteDialogDescription',
])

/** @param {string} path @param {string} value */
export function isPeopleLocaleValueAllowlisted(path, value) {
  if (PEOPLE_LOCALE_KEY_ALLOWLIST.has(path)) return true
  const v = (value || '').trim()
  if (v === 'Amastan' || v === 'DNS' || v === 'OS' || v === 'AD' || v === 'UPN' || v === 'Keycloak' || v === 'LDAP' || v === 'SSO' || v === 'LDAP') return true
  if (/\{\{username\}\}/.test(v) && path.includes('deleteConfirm')) return true
  if (/^[\d.A-Za-z:/_@.-]+$/.test(v) && !/[a-z]{4,}/i.test(v.replace(/[/.:@_-]/g, ''))) return true
  return false
}
