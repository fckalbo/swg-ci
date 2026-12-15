/**
 * W4-H: compute whether a locale is partially translated from key coverage
 * against en-US (not a hard-coded partial list).
 *
 * Uses Vite ``import.meta.glob`` so the same helper works in the browser bundle
 * and in Vitest (no Node ``fs``).
 */
const localeModules = import.meta.glob('./locales/*/*.json', { eager: true })

/**
 * Coverage below this ratio (keys present vs en-US) is marked partial.
 * Chosen so the launch complete set (en / fr / ar) stays above the line while
 * de / es / pt / ja / zh remain partial — computed, not a hard-coded code list.
 */
export const PARTIAL_COVERAGE_THRESHOLD = 0.94

function flat(obj, prefix = '') {
  /** @type {Record<string, string>} */
  const out = {}
  if (!obj || typeof obj !== 'object') return out
  for (const [k, v] of Object.entries(obj)) {
    const p = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) Object.assign(out, flat(v, p))
    else out[p] = String(v)
  }
  return out
}

/**
 * @param {string} code
 * @returns {Record<string, string>}
 */
export function loadLocaleFlat(code) {
  /** @type {Record<string, string>} */
  const out = {}
  const prefix = `./locales/${code}/`
  for (const [path, mod] of Object.entries(localeModules)) {
    if (!path.startsWith(prefix) || !path.endsWith('.json')) continue
    const data = /** @type {{ default?: Record<string, unknown> }} */ (mod).default ?? mod
    Object.assign(out, flat(data))
  }
  return out
}

/**
 * @param {string} code
 * @param {Record<string, string>} [enFlat]
 * @returns {{ total: number, present: number, ratio: number, partial: boolean }}
 */
export function localeCoverage(code, enFlat) {
  const en = enFlat || loadLocaleFlat('en-US')
  const total = Object.keys(en).length
  if (total === 0) return { total: 0, present: 0, ratio: 1, partial: false }
  if (code === 'en-US') return { total, present: total, ratio: 1, partial: false }
  const loc = loadLocaleFlat(code)
  let present = 0
  for (const key of Object.keys(en)) {
    if (Object.prototype.hasOwnProperty.call(loc, key) && String(loc[key] || '').trim()) {
      present += 1
    }
  }
  const ratio = present / total
  return {
    total,
    present,
    ratio,
    partial: ratio < PARTIAL_COVERAGE_THRESHOLD,
  }
}

/**
 * @param {string} code
 * @returns {boolean}
 */
export function isLocalePartial(code) {
  return localeCoverage(code).partial
}
