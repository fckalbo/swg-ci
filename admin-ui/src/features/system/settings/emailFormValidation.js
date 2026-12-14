const HOST_PATTERN = /^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$/
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

/**
 * @param {{ host?: string, port?: number | string, from_addr?: string } | null} form
 * @returns {('host' | 'port' | 'from_addr')[]}
 */
export function mailFieldsToCorrect(form) {
  if (!form) return []
  const bad = /** @type {('host' | 'port' | 'from_addr')[]} */ ([])
  const host = String(form.host ?? '').trim()
  if (!host || !HOST_PATTERN.test(host)) bad.push('host')
  const port = Number(form.port)
  if (!Number.isFinite(port) || port < 1 || port > 65535) bad.push('port')
  const from = String(form.from_addr ?? '').trim()
  if (!from || !EMAIL_PATTERN.test(from)) bad.push('from_addr')
  return bad
}
