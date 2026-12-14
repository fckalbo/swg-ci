import { formatApiError } from '@/shared/lib/formatApiError.js'

/**
 * Detect platform Phase B `409 module_off` (when backend lands).
 * @param {unknown} err
 */
export function isModuleOffError(err) {
  const status = /** @type {{ response?: { status?: number, data?: { detail?: string, code?: string } } }} */ (err)?.response
    ?.status
  const data = /** @type {{ response?: { data?: { detail?: { code?: string } | string } } }} */ (err)?.response?.data
  const detail = data?.detail
  const code =
    typeof detail === 'object' && detail && 'code' in detail
      ? String(detail.code || '')
      : typeof detail === 'string'
        ? ''
        : ''
  const detailText = typeof detail === 'string' ? detail : ''
  return status === 409 && (code === 'module_off' || /module_off/i.test(detailText))
}

/**
 * @param {unknown} err
 */
/**
 * @param {unknown} err
 * @param {(key: string) => string} t
 */
export function moduleOffMessage(err, t) {
  if (isModuleOffError(err)) return t('common.notConfigured')
  return formatApiError(err)
}
