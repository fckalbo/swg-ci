import {
  isAgentRefusing,
  isControlPlaneUnreachable,
  isNoGateway,
  isOldCertificate,
  isOffPath,
  needsAgentUpdate,
  refusedOrders,
  refusesNetwork,
} from './fleetHealth.js'

/**
 * Four arches for a PC: Agent → Proxy settings → Certificate → Gateways.
 * @param {Record<string, unknown> | null | undefined} row
 * @param {(key: string, opts?: Record<string, unknown>) => string} t
 */
export function pcGateSteps(row, t) {
  const agentRunning = String(row?.status || '') === 'active'
  const agentVersion = row?.agent_version || row?.telemetry?.agent_version || ''
  const noControl = row ? isControlPlaneUnreachable(row) : false
  const offPath = row ? isOffPath(row) : false
  const oldCert = row ? isOldCertificate(row) : false

  let proxyVariant = 'passed'
  if (offPath) proxyVariant = 'decided-block'

  let certVariant = 'passed'
  if (oldCert) certVariant = 'timeout'

  let gwVariant = offPath ? 'skipped' : 'passed'

  let agentVariant = agentRunning ? 'passed' : 'skipped'
  let agentNote = agentRunning
    ? t('detail.gate.agentRunning', { version: agentVersion || '—' })
    : t('detail.gate.agentNotRunning')

  let proxyNote = t('detail.gate.proxyOk')
  if (offPath && isNoGateway(row)) {
    proxyNote = t('detail.gate.proxyNoGateway')
  } else if (offPath) {
    proxyNote = row?.proxy_changed_at
      ? t('detail.gate.proxyChangedAt', { time: row.proxy_changed_at })
      : t('detail.gate.proxyChangedUnknown')
  }

  const certNote = oldCert ? t('detail.gate.certOld') : t('detail.gate.certCurrent')
  let gwNote = offPath ? t('detail.gate.gatewaysNotReached') : t('detail.gate.gatewaysReached')

  // F-082: the agent cannot reach :8443, so the appliance knows nothing about its proxy or path.
  if (noControl) {
    agentVariant = 'timeout'
    agentNote = t('detail.gate.agentNoControl')
    proxyVariant = 'skipped'
    proxyNote = t('detail.gate.proxyUnknown')
    gwVariant = 'skipped'
    gwNote = t('detail.gate.gatewaysUnknown')
  }

  // AG-07: the agent took the answer but refused orders in it (or needs an update to verify
  // them). It is not simply "Running", and a refused proxy order says nothing about the proxy.
  if (!noControl && row && isAgentRefusing(row)) {
    agentVariant = 'timeout'
    agentNote = needsAgentUpdate(row)
      ? t('detail.gate.agentNeedsUpdate')
      : t('detail.gate.agentRefusing', { codes: refusedOrders(row).join(', ') })
    if (refusesNetwork(row)) {
      proxyVariant = 'skipped'
      proxyNote = t('detail.gate.proxyRefused')
      gwVariant = 'skipped'
      gwNote = t('detail.gate.gatewaysUnknown')
    }
  }

  return [
    { variant: agentVariant, label: t('detail.gate.agent'), note: agentNote },
    { variant: proxyVariant, label: t('detail.gate.proxy'), note: proxyNote },
    { variant: certVariant, label: t('detail.gate.certificate'), note: certNote },
    { variant: gwVariant, label: t('detail.gate.gateways'), note: gwNote },
  ]
}
