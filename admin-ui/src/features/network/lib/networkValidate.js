/**
 * Convert IPv4 prefix length (1–32) to dotted-decimal subnet mask for display.
 * @param {string|number} prefixLength
 * @returns {string} Dotted mask or empty string when invalid.
 */
export function computeSubnetMaskFromPrefix(prefixLength) {
  const prefix = Number.parseInt(String(prefixLength), 10)
  if (!Number.isInteger(prefix) || prefix < 1 || prefix > 32) return ''
  const mask = (0xffffffff << (32 - prefix)) >>> 0
  return [(mask >>> 24) & 255, (mask >>> 16) & 255, (mask >>> 8) & 255, mask & 255].join('.')
}
