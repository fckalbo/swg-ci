/**
 * Vite dev-server proxy bypass: serve index.html for SPA navigations that share a
 * prefix with sidecar proxy paths (e.g. React `/admin` vs sidecar `/admin/*` API).
 *
 * Only document-style GETs (Accept: text/html) are bypassed so XHR/fetch to
 * `/admin/users` and similar API paths still reach the sidecar.
 *
 * @param {string[]} spaPaths
 * @returns {(req: import('http').IncomingMessage) => string | undefined}
 */
export function spaProxyBypass(spaPaths) {
  return (req) => {
    const pathname = (req.url || '').split('?')[0]
    if (req.method !== 'GET') return undefined

    const accept = String(req.headers?.accept ?? '')
    if (!accept.includes('text/html')) return undefined

    const isSpaNavigation = spaPaths.some(
      (base) => pathname === base || pathname.startsWith(`${base}/`),
    )
    return isSpaNavigation ? '/index.html' : undefined
  }
}
