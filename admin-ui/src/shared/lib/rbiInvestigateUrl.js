/**
 * Build a URL to open the remote browser investigation launcher with a target URL.
 * Set VITE_RBI_INVESTIGATE_ENDPOINT to your launcher base on the data plane.
 * @param {string} absoluteUrl Target URL to open in isolation.
 * @returns {string | null} Launcher URL, or null when no endpoint is configured.
 */
export function buildRbiInvestigateUrl(absoluteUrl) {
  const raw = (import.meta.env.VITE_RBI_INVESTIGATE_ENDPOINT || '').trim()
  if (!raw) return null
  try {
    const base = new URL(raw)
    base.searchParams.set('url', absoluteUrl)
    return base.toString()
  } catch {
    const sep = raw.includes('?') ? '&' : '?'
    return `${raw}${sep}url=${encodeURIComponent(absoluteUrl)}`
  }
}