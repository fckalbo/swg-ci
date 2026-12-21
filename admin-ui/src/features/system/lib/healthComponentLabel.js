/**
 * @param {string} id
 * @param {string | undefined} status
 * @param {(key: string, options?: object | string) => string} t
 */
import { legacyRbiHealthComponentId } from '@/shared/lib/rbiLegacyIds.js'

export function healthComponentLabel(id, status, t) {
  const labelId = id === legacyRbiHealthComponentId() ? 'goblin' : id
  if (status === 'not_in_edition') {
    const base = t(`healthPage.components.${labelId}`, labelId)
    return t('healthPage.components.notInEdition', { label: base })
  }
  // Single sign-on off: no Keycloak runs, by design. "Sign-in: not configured" would read as
  // if nobody could sign in.
  if (labelId === 'keycloak' && status === 'not_configured') return t('healthPage.components.keycloakOff')
  if (labelId === 'blocky') {
    if (status === 'not_configured') return t('healthPage.components.blockyOff')
    if (status === 'healthy') return t('healthPage.components.blockyOn')
    return t(`healthPage.components.${labelId}`, labelId)
  }
  return t(`healthPage.components.${labelId}`, t('healthPage.components._other', { id }))
}

/**
 * Plain words under a row's state chip, or null.
 * W6-R (ruling L3141): the red "Admin trail signing" row says which case it is.
 * @param {{ id?: string, status?: string, reason?: string, detail?: string } | undefined} row
 * @param {(key: string, options?: object | string) => string} t
 */
export function healthRowNote(row, t) {
  if (!row) return null
  if (row.id === 'audit_signing' && row.status === 'unhealthy') {
    if (row.reason === 'missing') return t('healthPage.auditSigningMissing')
    if (row.reason === 'too_short') return t('healthPage.auditSigningTooShort')
    return row.detail ? String(row.detail) : null
  }
  // LABA-11: company sign-in fails for every AD user while the directory does not answer.
  if (row.id === 'directory' && row.status === 'unhealthy') return t('healthPage.directoryUnreachable')
  if (row.status === 'unknown' && row.detail) return t('healthPage.unknownReason', { reason: row.detail })
  return null
}
