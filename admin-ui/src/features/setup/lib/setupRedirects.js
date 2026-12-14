/** @param {string} pathname @param {string} [search] */
export function setupRedirectTarget(pathname, search = '') {
  if (pathname === '/onboarding' || pathname === '/onboarding/') {
    const params = new URLSearchParams(search)
    const q = params.toString()
    return q ? `/setup?${q}` : '/setup'
  }
  return null
}
