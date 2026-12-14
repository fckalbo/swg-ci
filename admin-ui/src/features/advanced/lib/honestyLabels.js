/** Plain-language labels for GET /api/v1/honesty/status lock and sensor ids (sidecar honesty routes). */

/** @type {Record<string, string>} */
export const LOCK_LABEL_KEYS = {
  scan_fail_mode: 'honesty.locks.scanFailMode',
  no_8010_tls_claim: 'honesty.locks.enrollHttp',
  no_headscale: 'honesty.locks.noVpnMesh',
  tray_notify_deferred: 'honesty.locks.trayNotify',
  ready_independent_of_sensors: 'honesty.locks.readyIndependent',
  windows_frozen_baseline: 'honesty.locks.windowsBaseline',
}

/** @type {Record<string, string>} */
export const LOCK_DETAIL_KEYS = {
  scan_fail_mode: 'honesty.lockDetails.scanFailMode',
  no_8010_tls_claim: 'honesty.lockDetails.enrollHttp',
  no_headscale: 'honesty.lockDetails.noVpnMesh',
  tray_notify_deferred: 'honesty.lockDetails.trayNotify',
  ready_independent_of_sensors: 'honesty.lockDetails.readyIndependent',
  windows_frozen_baseline: 'honesty.lockDetails.windowsBaseline',
}

/** @type {Record<string, string>} */
export const SENSOR_LABEL_KEYS = {
  clamav: 'honesty.sensors.clamav',
  blocky: 'honesty.sensors.blocky',
  opa: 'honesty.sensors.opa',
  pomerium: 'honesty.sensors.pomerium',
  correlator: 'honesty.sensors.correlator',
  casb_ai_safe: 'honesty.sensors.casbAiSafe',
  saas_data_posture: 'honesty.sensors.saasDataPosture',
  ai_guard_health: 'honesty.sensors.aiGuardHealth',
  ai_guard_isolation: 'honesty.sensors.aiGuardIsolation',
  ai_guard_cluster: 'honesty.sensors.aiGuardCluster',
  ai_guard_policy: 'honesty.sensors.aiGuardPolicy',
  ai_guard_drill: 'honesty.sensors.aiGuardDrill',
  ai_guard_chain: 'honesty.sensors.aiGuardChain',
  ai_guard_gap: 'honesty.sensors.aiGuardGap',
}

/** @type {Record<string, string>} */
export const SENSOR_STATUS_KEYS = {
  ok: 'honesty.sensorOk',
  degraded: 'honesty.sensorDegraded',
  not_configured: 'honesty.sensorOff',
  down: 'honesty.sensorDown',
  fail: 'honesty.sensorFail',
  unknown: 'honesty.sensorUnknown',
}

/**
 * @param {string} id
 * @param {Record<string, string>} map
 */
export function labelKeyForId(id, map) {
  if (!id) return ''
  return map[id] || ''
}

/**
 * @param {unknown} detail
 * @returns {Array<{ key: string, value: string }>}
 */
export function formatFlagDetailLines(detail) {
  if (detail == null) return []
  if (typeof detail !== 'object' || Array.isArray(detail)) {
    return [{ key: 'value', value: String(detail) }]
  }
  return Object.entries(detail).map(([key, value]) => ({
    key,
    value: value == null ? '' : typeof value === 'object' ? JSON.stringify(value) : String(value),
  }))
}
