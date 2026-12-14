/**
 * Why the Windows agent bundle cannot be downloaded, as an i18n key under `agent.reason.*`,
 * or '' when it can. Reads GET /admin/endpoints/windows-agent:
 * - `reason` (W2-I): `no_bundle` (Lite ships none, F-085), `bundle_incomplete`, `ca_missing`;
 * - `ca_available` (W2-I): false when the appliance CA the bundle must carry is missing (F-082);
 * - `available`: an older sidecar sends only this.
 * @param {Record<string, unknown> | null | undefined} info
 * @param {{ isError?: boolean }} [state]
 * @returns {'' | 'checkFailed' | 'noBundle' | 'bundleIncomplete' | 'caMissing' | 'unavailable'}
 */
export function agentBundleBlockReason(info, { isError = false } = {}) {
  if (isError) return 'checkFailed'
  if (!info || typeof info !== 'object') return ''
  if (info.reason === 'no_bundle') return 'noBundle'
  if (info.reason === 'bundle_incomplete') return 'bundleIncomplete'
  if (info.reason === 'ca_missing' || info.ca_available === false) return 'caMissing'
  if (info.available !== true) return 'unavailable'
  return ''
}

/**
 * The 503 detail of a refused download. axios hands back a Blob for `responseType: 'blob'`,
 * so the sidecar's reason would otherwise show as "Request failed with status code 503".
 * @param {unknown} err
 * @returns {Promise<string>}
 */
export async function blobErrorDetail(err) {
  const data = /** @type {{ response?: { data?: unknown } }} */ (err)?.response?.data
  if (!data || typeof data !== 'object' || typeof (/** @type {Blob} */ (data).text) !== 'function') return ''
  try {
    const parsed = JSON.parse(await /** @type {Blob} */ (data).text())
    return typeof parsed?.detail === 'string' ? parsed.detail : ''
  } catch {
    return ''
  }
}
