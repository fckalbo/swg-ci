/**
 * Map networkDesired.isolationError() English to setup i18n keys.
 * @param {string} err
 */
export function setupIsolationMessageKey(err) {
  const e = String(err || '')
  if (e.includes('distinct data interface')) return 'network.isoErrDataNic'
  if (e.includes('distinct management')) return 'network.isoErrDistinct'
  return null
}
