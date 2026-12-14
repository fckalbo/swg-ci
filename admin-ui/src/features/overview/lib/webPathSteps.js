import { GATEWAY_IDS } from '@/app/gatewaySync.js'

/**
 * @param {unknown} components
 * @param {string} id
 */
function componentStatus(components, id) {
  if (!Array.isArray(components)) return 'unknown'
  const hit = components.find((c) => String(c?.id) === id || String(c?.id) === id.replace(/-/g, '_'))
  if (!hit) return 'unknown'
  if (hit.status === 'healthy') return 'healthy'
  if (hit.status === 'unhealthy') return 'unhealthy'
  if (hit.status === 'not_configured') return 'not_configured'
  return 'unknown'
}

/**
 * @param {Record<string, { healthy?: boolean }> | undefined} details
 * @param {string[]} keys
 */
function detailsTone(details, keys) {
  if (!details) return 'unknown'
  const rows = keys.map((k) => details[k]).filter(Boolean)
  if (!rows.length) return 'unknown'
  if (rows.some((r) => r.healthy === false)) return 'unhealthy'
  if (rows.every((r) => r.healthy === true)) return 'healthy'
  return 'attention'
}

/**
 * @param {'healthy' | 'unhealthy' | 'attention' | 'unknown'} tone
 */
function variantForTone(tone) {
  if (tone === 'healthy') return 'decided-allow'
  if (tone === 'unhealthy') return 'decided-block'
  if (tone === 'attention') return 'timeout'
  return 'skipped'
}

/**
 * Four arches: staff PCs → gateways → checks → internet.
 * @param {{
 *   components?: { id?: string, status?: string }[],
 *   healthDetails?: Record<string, { healthy?: boolean }>,
 *   trust?: { state?: 'loaded' | 'unavailable' | 'loading', current?: number, total?: number },
 *   checksLatencyMs?: number | null,
 *   aiOn?: boolean,
 *   t: (key: string, opts?: Record<string, unknown>) => string,
 * }} input
 *   `aiOn: false` (edition without ai-edge, e.g. Lite): the checks step leaves out the AI
 *   service and does not say "AI".
 */
export function webPathStepsFromProbes(input) {
  const { components = [], healthDetails, trust, checksLatencyMs, aiOn = true, t } = input

  let staffVariant = 'skipped'
  let staffNote = t('webPath.staffUnavailable')
  if (trust?.state === 'loaded' && trust.total != null && Number(trust.total) > 0) {
    const current = Number(trust.current ?? 0)
    const total = Number(trust.total)
    staffNote = t('webPath.staffTrustCount', { current, total })
    staffVariant = current >= total ? 'decided-allow' : 'timeout'
  } else if (trust?.state === 'loading') {
    staffNote = t('webPath.staffLoading')
    staffVariant = 'skipped'
  }

  const gatewayIds = GATEWAY_IDS
  const up = gatewayIds.filter((id) => componentStatus(components, id) === 'healthy').length
  const gwUnhealthy = gatewayIds.some((id) => componentStatus(components, id) === 'unhealthy')
  const gatewayTone = gwUnhealthy ? 'unhealthy' : up === gatewayIds.length ? 'healthy' : up > 0 ? 'attention' : 'unknown'
  const gatewayNote =
    up === gatewayIds.length
      ? t('webPath.gatewaysUpHa', { up, total: gatewayIds.length })
      : t('webPath.gatewaysPartial', { up, total: gatewayIds.length })

  const checkKeys = aiOn ? ['sidecar-a', 'sidecar-b', 'triton'] : ['sidecar-a', 'sidecar-b']
  const detailsToneChecks = detailsTone(healthDetails, checkKeys)
  const triton = aiOn ? healthDetails?.triton : null
  let checksTone = detailsToneChecks
  if (triton?.healthy === false && /skip|dev/i.test(String(triton.message || ''))) {
    checksTone = 'attention'
  }
  const latency =
    checksLatencyMs != null && Number.isFinite(Number(checksLatencyMs))
      ? t('webPath.checksLatency', { ms: Math.round(Number(checksLatencyMs)) })
      : t('webPath.checksLatencyUnavailable')
  const checksNote = `${aiOn ? t('webPath.checksKinds') : t('webPath.checksKindsNoAi')} · ${latency}`

  const internetProbe = healthDetails?.internet
  let internetVariant = 'skipped'
  let internetNote = t('webPath.internetNotMeasured')
  if (internetProbe && typeof internetProbe.healthy === 'boolean') {
    internetVariant = internetProbe.healthy ? 'decided-allow' : 'decided-block'
    internetNote = internetProbe.healthy ? t('webPath.internetReachable') : t('webPath.internetDegraded')
  }

  return [
    { id: 'staff', variant: staffVariant, label: t('webPath.staff'), note: staffNote },
    { id: 'gateways', variant: variantForTone(gatewayTone), label: t('webPath.gateways'), note: gatewayNote },
    { id: 'checks', variant: variantForTone(checksTone), label: t('webPath.checks'), note: checksNote },
    { id: 'internet', variant: internetVariant, label: t('webPath.internet'), note: internetNote },
  ]
}

/**
 * @param {ReturnType<typeof webPathStepsFromProbes>} steps
 */
export function webPathSummaryTone(steps) {
  if (steps.some((s) => s.variant === 'decided-block')) return 'reduced'
  for (const step of steps) {
    if (step.variant === 'timeout') return 'attention'
    // Unknown gateway/checks probes (skipped) warrant attention; staff/internet "not yet" skips do not.
    if ((step.id === 'gateways' || step.id === 'checks') && step.variant === 'skipped') return 'attention'
  }
  return 'clear'
}
