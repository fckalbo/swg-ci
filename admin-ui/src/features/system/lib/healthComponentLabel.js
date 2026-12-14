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
