/** @type {Record<string, string>} service container name patterns → i18n key under logs.groups */
const SERVICE_GROUP_RULES = [
  [/sidecar|haproxy|envoy/, 'webFiltering'],
  [/triton|milvus|edge-ai|classifier/, 'aiChecks'],
  [/keycloak|pomerium|ztna|ldap/, 'accessSignIn'],
  [/goblin|rbi/, 'safeBrowser'],
  [/clamav|dlp|scan|rspamd/, 'filesDlp'],
  [/blocky|dns/, 'dnsBlocking'],
]

/**
 * @param {string} name container name
 * @returns {string} i18n key suffix for logs.groups.*
 */
export function logServiceGroupKey(name) {
  const n = String(name || '').toLowerCase()
  for (const [re, key] of SERVICE_GROUP_RULES) {
    if (re.test(n)) return key
  }
  return 'system'
}

export {
  canQueryLogs,
  normalizeLogServiceList,
  pickDefaultLogService,
  PREFERRED_LOG_SERVICE,
} from './logServicePicker.js'
