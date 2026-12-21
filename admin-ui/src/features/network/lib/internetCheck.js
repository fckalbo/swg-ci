/**
 * W6F round 2: words for the Network > Overview "Internet check" card (superadmin).
 * Keys live in the `system` namespace under `networkInternetCheck`.
 */
import { formatApiError } from '@/shared/lib/formatApiError.js'

const K = 'networkInternetCheck'

/** One address per line or comma; blanks dropped. @param {string} text */
export function parseTargetsText(text) {
  return String(text || '')
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean)
}

/**
 * Plain words for one check result (`POST /admin/network/internet-check/test`).
 * @param {{ state?: string }} result
 * @param {(key: string, opts?: object) => string} t
 * @returns {{ tone: 'ok' | 'bad' | 'warn', title: string, body: string }}
 */
export function internetCheckResultWords(result, t) {
  switch (result?.state) {
    case 'reachable':
      return { tone: 'ok', title: t(`${K}.reachableTitle`), body: t(`${K}.reachableBody`) }
    case 'unreachable':
      return { tone: 'bad', title: t(`${K}.unreachableTitle`), body: t(`${K}.unreachableBody`) }
    case 'dns_down':
      return { tone: 'bad', title: t(`${K}.dnsDownTitle`), body: t(`${K}.dnsDownBody`) }
    default:
      return { tone: 'warn', title: t(`${K}.notSetUpTitle`), body: t(`${K}.notSetUpBody`) }
  }
}

/**
 * Why a save or a test was refused, in plain words.
 * @param {unknown} err Axios error
 * @param {(key: string, opts?: object) => string} t
 */
export function internetCheckErrorWords(err, t) {
  const detail = /** @type {any} */ (err)?.response?.data?.detail
  const code = detail && typeof detail === 'object' ? detail.code : ''
  if (code === 'targets_refused') {
    const entries = Array.isArray(detail.refused) ? detail.refused.join(', ') : ''
    return t(`${K}.errorTargetsRefused`, { entries })
  }
  if (code === 'targets_empty') return t(`${K}.errorTargetsEmpty`)
  if (code === 'dns_name_refused') return t(`${K}.errorDnsName`)
  if (code === 'store_unavailable') return t(`${K}.errorStore`)
  if (code === 'test_rate_limited') return t(`${K}.errorTooManyTests`)
  return formatApiError(err)
}

/** @param {string} source console | environment | default */
export function internetCheckSourceWords(source, t) {
  if (source === 'console') return t(`${K}.sourceConsole`)
  if (source === 'environment') return t(`${K}.sourceEnvironment`)
  return t(`${K}.sourceDefault`)
}
