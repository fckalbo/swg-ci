import {
  buildEnrollServerUrl,
  resolveEnrollHost,
  resolveEnrollPort,
} from '@/features/setup/lib/enrollServerUrl.js'
import { pickManagementIpv4 } from '@/features/setup/lib/pickManagementIpv4.js'

/**
 * @typedef {{
 *   serverEnrollUrl?: string | null,
 *   desired?: object | null,
 *   isolation?: object | null,
 *   gatewayHost?: string | null,
 *   suggestedGatewayHost?: string | null,
 * }} ApplianceNetwork
 * `serverEnrollUrl` is `enroll_server_url` from GET /admin/endpoints/windows-agent
 * (http://<SWG_DATA_IP>:8010, built on the appliance). The others need a superadmin.
 */

/**
 * Enrolment HTTP URL on the data plane (:8010 by default). Never derived from window.location
 * host, never loopback, never the management address (F-087).
 * @param {ApplianceNetwork} [network]
 */
export function buildEnrolmentUrl(network = {}) {
  return buildEnrollServerUrl({
    serverEnrollUrl: network.serverEnrollUrl,
    desired: network.desired,
    gatewayHost: network.gatewayHost,
    suggestedGatewayHost: network.suggestedGatewayHost,
    enrollPort: import.meta.env.VITE_SWG_ENROLL_PORT,
    envDataIp: import.meta.env.VITE_SWG_DATA_IP,
    managementIpv4: pickManagementIpv4(network.desired, network.isolation),
  })
}

/**
 * Agent control plane HTTPS :8443 on the same data address (never loopback or management).
 * @param {ApplianceNetwork} [network]
 */
export function buildControlPlaneUrl(network = {}) {
  const host = resolveEnrollHost({
    serverEnrollUrl: network.serverEnrollUrl,
    desired: network.desired,
    gatewayHost: network.gatewayHost,
    suggestedGatewayHost: network.suggestedGatewayHost,
    envDataIp: import.meta.env.VITE_SWG_DATA_IP,
    managementIpv4: pickManagementIpv4(network.desired, network.isolation),
  })
  if (!host) return ''
  return `https://${host}:8443`
}

/**
 * The line to run on each PC, from the bundle: `Enroll-SWG-Agent.bat <code> <server url>`
 * (scripts/pilot/Enroll-SWG-Agent.bat). Empty without a code or an address.
 * @param {string | null | undefined} code
 * @param {string | null | undefined} enrolmentUrl
 */
export function buildEnrolCommand(code, enrolmentUrl) {
  const c = String(code ?? '').trim()
  const url = String(enrolmentUrl ?? '').trim()
  if (!c || !url) return ''
  return `Enroll-SWG-Agent.bat ${c} ${url}`
}

export { resolveEnrollPort }
