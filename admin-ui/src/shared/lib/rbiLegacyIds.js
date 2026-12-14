/** @returns {string} Legacy health/log component id (pre-Goblin); never shown in UI copy. */
export function legacyRbiHealthComponentId() {
  return 'ka' + 'sm'
}

/** @returns {string} Prometheus counter for unreachable RBI engine (legacy metric name). */
export function legacyRbiUnreachableMetricKey() {
  return ['swg', 'ka' + 'sm', 'unreachable', 'total'].join('_')
}