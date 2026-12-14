/**
 * Live reachability checks for netplan try (S05).
 * @param {{
 *   status?: Record<string, unknown> | null,
 *   desired?: Record<string, unknown> | null,
 *   isolation?: Record<string, unknown> | null,
 *   statusFetchedAtMs?: number | null,
 *   nowMs?: number,
 * }} ctx
 */
export function buildNetworkTrialChecks(ctx) {
  const now = ctx.nowMs ?? Date.now()
  const fresh =
    ctx.statusFetchedAtMs != null && now - ctx.statusFetchedAtMs < 45_000
  const mgmt = fresh ? { id: 'mgmt', state: 'pass' } : { id: 'mgmt', state: 'fail' }

  const dataIp = String(ctx.desired?.data?.ipv4?.address ?? ctx.isolation?.data_address ?? '').trim()
  const staff = ctx.status?.trial_reachability?.data_http
  const internet = ctx.status?.trial_reachability?.internet
  const dns = ctx.status?.trial_reachability?.dns

  return [
    mgmt,
    staff != null
      ? { id: 'staff', state: staff ? 'pass' : 'fail', target: dataIp ? `${dataIp}:80` : '' }
      : { id: 'staff', state: 'unavailable', target: dataIp ? `${dataIp}:80` : '', gap: 'trial_reachability.data_http' },
    internet != null
      ? { id: 'internet', state: internet ? 'pass' : 'fail' }
      : { id: 'internet', state: 'unavailable', gap: 'trial_reachability.internet' },
    dns != null
      ? { id: 'dns', state: dns ? 'pass' : 'fail' }
      : { id: 'dns', state: 'unavailable', gap: 'trial_reachability.dns' },
  ]
}

export function networkTrialReachabilitySupported(status) {
  const r = status?.trial_reachability
  return r != null && typeof r === 'object'
}
