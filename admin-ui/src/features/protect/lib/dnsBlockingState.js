/**
 * DNS blocking is roadmap — never treat as live in the UI.
 * @param {{ configured?: boolean, ff_dns_blocking_enabled?: boolean, status?: string } | null | undefined} status
 */
export function dnsBlockingHonestState(status) {
  const flag = Boolean(status?.ff_dns_blocking_enabled ?? status?.configured)
  return {
    /** UI must always show coming / not enabled until product enables the flag. */
    showAsLive: false,
    flagReportedOn: flag,
    status: status?.status || (flag ? 'configured' : 'not_configured'),
  }
}
