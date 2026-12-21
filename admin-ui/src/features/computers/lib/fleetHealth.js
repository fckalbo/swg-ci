/** Plain-language fleet health filters and sort order (P01 health banner + table). */

import { channelErrorCodes, unsupportedOsCodes } from './unsupportedOs.js'

const DAY_MS = 86400000

export const SILENT_DAYS = 3

/** @param {string | number | undefined | null} hb */
export function parseHeartbeat(hb) {
  if (hb == null || hb === '') return null
  const t = typeof hb === 'number' ? hb : Date.parse(String(hb))
  return Number.isNaN(t) ? null : t
}

/** @param {unknown} doc */
function isBootstrapOnlyDoc(doc) {
  return Boolean(doc && typeof doc === 'object' && /** @type {{ bootstrap_only?: unknown }} */ (doc).bootstrap_only === true)
}

/**
 * The PC is enrolled but cannot use the control link on the data address's :8443 (F-082).
 * It still talks to :8010, which answers only the bootstrap view, and its ack there is stored
 * with `bootstrap_only: true` (sidecar/app/pilot/desired_state.py `_bootstrap_ack_fields`).
 * Usual causes: an old agent bundle (lab CA), or :8443 blocked. A full ack on :8443 replaces
 * telemetry and the ack, so the flag clears once the PC gets through.
 * @param {Record<string, unknown>} row
 */
export function isControlPlaneUnreachable(row) {
  return isBootstrapOnlyDoc(row?.telemetry) || isBootstrapOnlyDoc(row?.desired_state_ack)
}

/** @param {Record<string, unknown>} row @returns {string[]} */
export function refusedOrders(row) {
  const list = row?.refused
  if (!Array.isArray(list)) return []
  // The same ack list carries what the agent cannot do on this system ("<area>:unsupported_*",
  // "<area>:error_*"): not refusals. Drop only what the Linux pack's classifier names; every other
  // code, known or not, stays a refusal (a security signal).
  const asRow = { telemetry: { refused: list } }
  const system = new Set([...unsupportedOsCodes(asRow), ...channelErrorCodes(asRow)])
  return list.filter((c) => typeof c === 'string' && c && !system.has(c))
}

/**
 * AG-07: the agent has not pinned this appliance (`needs_agent_update`, from the ack's
 * `appliance_pin`), so it refuses CA and package changes, and the unsigned sections too once
 * its pin is lost.
 * @param {Record<string, unknown>} row
 */
export function needsAgentUpdate(row) {
  return row?.needs_agent_update === true
}

/**
 * AG-07: the PC's last ack named orders it refused (`refused`, sidecar desired_state.py), or its
 * agent needs an update. Never "On the path".
 * @param {Record<string, unknown>} row
 */
export function isAgentRefusing(row) {
  return needsAgentUpdate(row) || refusedOrders(row).length > 0
}

/**
 * The agent refused the proxy order: it holds none, so proxy_ok=false says nothing about a change
 * made on the PC.
 * @param {Record<string, unknown>} row
 */
export function refusesNetwork(row) {
  return refusedOrders(row).some((c) => c.startsWith('network:'))
}

/**
 * Round 2: the appliance sent proxy_mode "none" because it has no client gateway address. The
 * agent then sets no proxy, so the PC is off the path, whatever proxy_ok an older agent reports.
 * @param {Record<string, unknown>} row
 */
export function isNoGateway(row) {
  return row?.no_gateway === true || row?.desired_proxy_mode === 'none'
}

/**
 * Proven proxy change on the PC ("Off the path"). A PC stuck on :8010 is not one: the
 * appliance itself writes proxy_ok=false for it because the bootstrap view sets no proxy.
 * @param {Record<string, unknown>} row @param {number} [now]
 */
export function isOffPath(row, now = Date.now()) {
  if (isControlPlaneUnreachable(row)) return false
  if (isNoGateway(row)) return true
  if (refusesNetwork(row)) return false
  if (row.bypass_alert) return true
  if (row.proxy_ok === false) return true
  if (row.protection_state === 'endpoint_only') return true
  return false
}

/** @param {Record<string, unknown>} row @param {number} [now] */
export function isSilent(row, now = Date.now()) {
  if (isOffPath(row, now) || isControlPlaneUnreachable(row)) return false
  const hb = parseHeartbeat(row.last_heartbeat)
  if (!hb) return true
  return now - hb >= SILENT_DAYS * DAY_MS
}

/**
 * W2-PF11: after a CA switch, the PC's last report shows it trusts the new appliance CA neither
 * as pinned nor as next (`ca_reenrol_needed`, sidecar/app/pilot/ca_transition.py): it can no
 * longer verify :8443 and needs re-enrolment.
 * @param {Record<string, unknown>} row
 */
export function isCaReenrolNeeded(row) {
  return row?.ca_reenrol_needed === true
}

/** @param {Record<string, unknown>} row */
export function isOldCertificate(row) {
  const trust = String(row.ca_trust || '').toLowerCase()
  return trust === 'stale' || trust === 'old'
}

/**
 * Web path status for chips and filters.
 * @returns {'offPath' | 'controlUnreachable' | 'silent' | 'needsAgentUpdate' | 'refusingOrders' | 'onPath'}
 */
export function pathStatus(row, now = Date.now()) {
  if (isOffPath(row, now)) return 'offPath'
  if (isControlPlaneUnreachable(row)) return 'controlUnreachable'
  if (isSilent(row, now)) return 'silent'
  if (needsAgentUpdate(row)) return 'needsAgentUpdate'
  if (isAgentRefusing(row)) return 'refusingOrders'
  return 'onPath'
}

/** Lower sorts first (problems rise to the top). */
export function pathSortRank(status) {
  if (status === 'offPath') return 0
  if (status === 'controlUnreachable') return 1
  if (status === 'silent') return 2
  if (status === 'needsAgentUpdate' || status === 'refusingOrders') return 3
  return 4
}

/**
 * @param {Record<string, unknown>[]} rows
 * @param {{ now?: number, healthFilter?: string | null }} [opts]
 */
export function filterByHealth(rows, { now = Date.now(), healthFilter = null } = {}) {
  if (!healthFilter) return rows
  return (rows || []).filter((row) => {
    if (healthFilter === 'onPath') return pathStatus(row, now) === 'onPath' && !isOldCertificate(row)
    if (healthFilter === 'silent') return isSilent(row, now)
    if (healthFilter === 'offPath') return isOffPath(row, now)
    if (healthFilter === 'controlUnreachable') return isControlPlaneUnreachable(row)
    if (healthFilter === 'oldCert') return isOldCertificate(row)
    if (healthFilter === 'agentRefusing') return isAgentRefusing(row)
    return true
  })
}

/**
 * @param {Record<string, unknown>[]} rows
 * @param {number} [now]
 */
export function sortProblemsFirst(rows, now = Date.now()) {
  return [...(rows || [])].sort((a, b) => {
    const ra = pathSortRank(pathStatus(a, now))
    const rb = pathSortRank(pathStatus(b, now))
    if (ra !== rb) return ra - rb
    const ca = isOldCertificate(a) ? 1 : 0
    const cb = isOldCertificate(b) ? 1 : 0
    if (ca !== cb) return cb - ca
    const ha = parseHeartbeat(a.last_heartbeat) ?? 0
    const hb = parseHeartbeat(b.last_heartbeat) ?? 0
    return hb - ha
  })
}

/**
 * @param {Record<string, unknown>[]} liveRows
 * @param {number} [now]
 */
export function fleetHealthCounts(liveRows, now = Date.now()) {
  const rows = liveRows || []
  const onPath = rows.filter((r) => pathStatus(r, now) === 'onPath' && !isOldCertificate(r))
  const silent = rows.filter((r) => isSilent(r, now))
  const offPath = rows.filter((r) => isOffPath(r, now))
  const controlUnreachable = rows.filter((r) => isControlPlaneUnreachable(r))
  const oldCert = rows.filter((r) => isOldCertificate(r))
  const agentRefusing = rows.filter((r) => isAgentRefusing(r))
  return {
    total: rows.length,
    onPath: onPath.length,
    silent,
    offPath,
    controlUnreachable,
    oldCert,
    agentRefusing,
  }
}
