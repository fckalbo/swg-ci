const URL_RE = /https?:\/\/[^\s<>"']+/gi

/**
 * Extract unique HTTP(S) URLs from raw .eml bytes (mirrors ingesters/email/main.py).
 * @param {ArrayBuffer | Uint8Array} raw
 * @returns {string[]}
 */
export function extractUrlsFromEml(raw) {
  const bytes = raw instanceof ArrayBuffer ? new Uint8Array(raw) : raw
  const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes)
  const matches = text.match(URL_RE) ?? []
  return [...new Set(matches)]
}
