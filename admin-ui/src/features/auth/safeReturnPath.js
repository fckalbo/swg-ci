/**
 * Same-origin console path after sign-in (F-193). Rejects other origins,
 * protocol-relative URLs, and the auth routes themselves.
 *
 * @param {unknown} path pathname, or a full path including ?search and #hash
 * @param {string} [search] optional search including leading `?`
 * @param {string} [hash] optional hash including leading `#`
 * @returns {string}
 */
export function safeReturnPath(path, search = '', hash = '') {
  if (typeof path !== 'string') return '/'
  const raw = path.trim()
  // Browsers drop tab / newline / other control characters from URLs: '/\t/evil' becomes '//evil'.
  for (let i = 0; i < raw.length; i += 1) {
    const c = raw.charCodeAt(i)
    if (c < 0x20 || c === 0x7f) return '/'
  }
  if (!raw.startsWith('/') || raw.startsWith('//') || raw.startsWith('/\\')) return '/'
  if (raw.includes('://') || raw.includes('\\')) return '/'

  const pathOnly = raw.split('?')[0].split('#')[0]
  if (pathOnly === '/login' || pathOnly === '/callback') return '/'

  let q = typeof search === 'string' ? search : ''
  let h = typeof hash === 'string' ? hash : ''
  if (!q && raw.includes('?')) {
    q = `?${raw.split('?').slice(1).join('?').split('#')[0]}`
  }
  if (!h && raw.includes('#')) {
    h = `#${raw.split('#').slice(1).join('#')}`
  }
  if (q && !q.startsWith('?')) q = `?${q}`
  if (h && !h.startsWith('#')) h = `#${h}`

  return `${pathOnly}${q}${h}` || '/'
}
