/**
 * One way into Activity with a search (C-03). Activity reads `?q=`; the sidecar's global search
 * (sidecar/app/search_api.py `_activity_href`) builds the same parameter.
 */
export const ACTIVITY_SEARCH_PARAM = 'q'

/**
 * @param {{ q?: string, verdict?: string }} [opts]
 * @returns {string}
 */
export function activityHref({ q = '', verdict = '' } = {}) {
  const params = new URLSearchParams()
  const term = String(q ?? '').trim()
  if (term) params.set(ACTIVITY_SEARCH_PARAM, term)
  if (verdict) params.set('verdict', String(verdict))
  const qs = params.toString()
  return qs ? `/activity?${qs}` : '/activity'
}
