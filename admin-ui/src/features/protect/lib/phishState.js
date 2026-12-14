/**
 * @param {{ configured?: boolean, enabled?: boolean } | null | undefined} status
 */
export function phishWarningsEnabled(status) {
  return Boolean(status?.configured ?? status?.enabled)
}

/**
 * @param {'warn' | 'miss' | string | undefined} verdict
 */
export function mapPhishCheckVerdict(verdict) {
  return String(verdict || '').toLowerCase() === 'warn' ? 'warn' : 'miss'
}
