/**
 * W6F-LABA-SIGNIN (LABA-04 / LABA-03): Health during a short database or policy-cache outage.
 *
 * The API marks such answers ``read_only_since`` (the session is read-only: changes are refused)
 * and, when the page is the last full check rather than a live one, ``stale_since`` (when that
 * check ran). The Database and Policy cache rows are always checked live.
 */

/** @param {string | undefined | null} iso */
export function shortTime(iso) {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
}

/**
 * @param {{ stale_since?: string, read_only_since?: string } | undefined | null} data
 * @param {(key: string, options?: object) => string} t
 * @returns {{ title: string, body: string } | null}
 */
export function healthStaleNotice(data, t) {
  if (!data || (!data.stale_since && !data.read_only_since)) return null
  const title = t('healthPage.readOnlyTitle')
  if (data.stale_since) {
    return { title, body: t('healthPage.readOnlyStaleBody', { when: shortTime(data.stale_since) }) }
  }
  return { title, body: t('healthPage.readOnlyBody', { since: shortTime(data.read_only_since) }) }
}
