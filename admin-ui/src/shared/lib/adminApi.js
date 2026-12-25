import { api } from './api.js'
import { capDlpEventsLimit } from './dlpEventsQuery.js'

/**
 * Admin REST paths on the sidecar (proxied as `/admin/*` in Vite dev).
 * `tenantId` args are reserved for future superadmin scoping; the API today
 * scopes lists from the JWT tenant.
 */

/** @param {{ page?: number, pageSize?: number, q?: string }} [params] */
export async function getWhitelist(_tenantId = 'global', params = {}) {
  const { page = 1, pageSize = 50, q = '' } = params
  const { data } = await api.get('/admin/whitelist', {
    params: { page, page_size: pageSize, q: q || undefined },
  })
  return data
}

/** @param {string} domain */
export async function addToWhitelist(domain, _tenantId = 'global') {
  const { data } = await api.post('/admin/whitelist/add', { domain })
  return data
}

/** @param {string} domain */
export async function deleteFromWhitelist(domain, _tenantId = 'global') {
  const { data } = await api.post('/admin/whitelist/remove', { domain })
  return data
}

/**
 * @param {File} file
 * @param {{ replace?: boolean }} [opts]
 */
export async function uploadWhitelistFile(file, { replace = false } = {}) {
  const form = new FormData()
  form.append('file', file)
  const { data } = await api.post('/admin/whitelist/upload', form, {
    params: { replace },
    timeout: 120_000,
    transformRequest: [
      (body, headers) => {
        if (body instanceof FormData) {
          delete headers['Content-Type']
        }
        return body
      },
    ],
  })
  return data
}

/** Start a background Tranco whitelist merge job. */
export async function postWhitelistTrancoRefresh() {
  const { data } = await api.post('/admin/whitelist/tranco/refresh', {})
  return data
}

/** @param {string} jobId */
export async function getWhitelistJob(jobId) {
  const { data } = await api.get(`/admin/whitelist/jobs/${encodeURIComponent(jobId)}`)
  return data
}

/** @param {{ page?: number, pageSize?: number, q?: string }} [params] */
export async function getBlocklist(_tenantId = 'global', params = {}) {
  const { page = 1, pageSize = 50, q = '' } = params
  const { data } = await api.get('/admin/blocklist', {
    params: { page, page_size: pageSize, q: q || undefined },
  })
  return data
}

/** @param {string} domain */
export async function addToBlocklist(domain, _tenantId = 'global') {
  const { data } = await api.post('/admin/blocklist/add', { domain })
  return data
}

/** @param {string} domain */
export async function deleteFromBlocklist(domain, _tenantId = 'global') {
  const { data } = await api.post('/admin/blocklist/remove', { domain })
  return data
}

/** Fetch per-URL/domain policy overrides for the current tenant. */
export async function getOverrides() {
  const { data } = await api.get('/admin/overrides')
  return data
}

/**
 * Set an allow or block override for one hostname.
 * @param {string} urlOrDomain
 * @param {'allow'|'block'} verdict
 */
export async function setOverride(urlOrDomain, verdict) {
  const { data } = await api.post('/admin/override/set', { url: urlOrDomain, verdict })
  return data
}

/** @param {string} urlOrDomain */
export async function removeOverride(urlOrDomain) {
  const { data } = await api.post('/admin/override/remove', { url: urlOrDomain })
  return data
}

/**
 * @param {{ tenantId?: string, limit?: number }} params
 */
export async function getAuditLogs({ tenantId, limit = 50 } = {}) {
  const params = { limit }
  if (tenantId) params.tenant_id = tenantId
  const { data } = await api.get('/admin/audit', { params })
  return data
}

/** List console admin users (superadmin). */
export async function getAdminUsers() {
  const { data } = await api.get('/admin/users')
  return data
}

/** @param {Record<string, unknown>} payload */
export async function addAdminUser(payload) {
  const { data } = await api.post('/admin/users', payload)
  return data
}

/** @param {string} username */
export async function deleteAdminUser(username) {
  const { data } = await api.delete(`/admin/users/${encodeURIComponent(username)}`)
  return data
}

/** Learner worker tick (leader sidecar only); requires JWT `admin` / `superadmin`. */
export async function postTriggerLearner() {
  const { data } = await api.post('/admin/trigger-learner')
  return data
}

/** Learner-suggested wildcard domains pending review. */
export async function getWildcardsSuggested() {
  const { data } = await api.get('/admin/wildcards/suggested')
  return data
}

/** Approved wildcard patterns currently in effect. */
export async function getWildcardsActive() {
  const { data } = await api.get('/admin/wildcards/active')
  return data
}

/** @param {string} domain */
export async function approveWildcard(domain) {
  const { data } = await api.post('/admin/wildcards/approve', { domain })
  return data
}

/** @param {string} domain */
export async function ignoreWildcard(domain) {
  const { data } = await api.post('/admin/wildcards/ignore', { domain })
  return data
}

/** @param {string} domain */
export async function removeWildcard(domain) {
  const { data } = await api.post('/admin/wildcards/remove', { domain })
  return data
}

/** Domains exempted from SNI inspection. */
export async function getSniBypassList() {
  const { data } = await api.get('/admin/network/sni-bypass')
  return data
}

/** @param {string} domain */
export async function addSniBypass(domain) {
  const { data } = await api.post('/admin/network/sni-bypass', { domain })
  return data
}

/** @param {string} domain */
export async function removeSniBypass(domain) {
  const { data } = await api.delete('/admin/network/sni-bypass', { params: { domain } })
  return data
}

/** Keycloak LDAP user federation (admin JWT). */
/** Current Keycloak LDAP user federation component config. */
export async function getLdapFederation() {
  const { data } = await api.get('/admin/identity/ldap')
  return data
}

/** @param {Record<string, unknown>} payload */
export async function postLdapFederation(payload) {
  const { data } = await api.post('/admin/identity/ldap', payload)
  return data
}

/** @param {Record<string, unknown>} payload */
export async function postLdapTest(payload) {
  const { data } = await api.post('/admin/identity/ldap/test', payload)
  return data
}

/** PR19b: Keycloak password-grant smoke for one LDAP-backed user (not SSO/MFA replace). */
export async function postLdapLoginSmoke(payload) {
  const { data } = await api.post('/admin/identity/ldap/login-smoke', payload)
  return data
}

/** W5-SSO: IdP Kerberos / Windows-login status (superadmin; metadata only). */
export async function getKerberosStatus() {
  const { data } = await api.get('/admin/identity/kerberos')
  return data
}

/**
 * Upload IdP keytab (multipart). Never logs file bytes.
 * @param {{ file: File, spn: string }} args
 */
export async function postKerberosKeytab({ file, spn }) {
  const body = new FormData()
  body.append('keytab', file)
  body.append('spn', spn)
  const { data } = await api.post('/admin/identity/kerberos/keytab', body)
  return data
}

/** @param {{ spn: string, kerberos_realm: string }} payload */
export async function postKerberosConfigure(payload) {
  const { data } = await api.post('/admin/identity/kerberos/configure', payload)
  return data
}

/**
 * Sole writer of Kerberos last_probe.ok — requires Negotiate token (or body.negotiate).
 * @param {{ negotiate?: string }} [payload]
 */
export async function postKerberosSpnegoProbe(payload = {}) {
  const { data } = await api.post('/admin/identity/kerberos/spnego-probe', payload)
  return data
}

export async function deleteKerberosKeytab() {
  const { data } = await api.delete('/admin/identity/kerberos/keytab')
  return data
}

/** @param {{ search?: string, first?: number, max?: number }} [params] */
export async function getDirectoryUsers(params = {}) {
  const { search = '', first = 0, max = 50 } = params
  const qp = { first, max }
  if (search && String(search).trim()) qp.search = String(search).trim()
  const { data } = await api.get('/admin/directory/users', { params: qp })
  return data
}

/** LDAP last-sync metadata for the realm directory. */
export async function getDirectorySyncStatus() {
  const { data } = await api.get('/admin/directory/sync-status')
  return data
}

/** Trigger a Keycloak LDAP full sync job. */
export async function postDirectoryLdapSync() {
  const { data } = await api.post('/admin/directory/ldap-sync')
  return data
}

/** Organizational unit tree for directory import. */
export async function getDirectoryOus() {
  const { data } = await api.get('/admin/directory/ous')
  return data
}

/** Saved OU sync policy (selected DNs + include flags). */
export async function getDirectorySyncPolicy() {
  const { data } = await api.get('/admin/directory/sync-policy')
  return data
}

/** @param {{ selected_ou_dns?: string[], include_users?: boolean, include_computers?: boolean }} payload */
export async function putDirectorySyncPolicy(payload) {
  const { data } = await api.put('/admin/directory/sync-policy', payload)
  return data
}

/** Import selected OUs into the sidecar snapshot, then trigger Keycloak user sync. */
export async function postDirectorySync(payload = {}) {
  const { data } = await api.post('/admin/directory/sync', payload)
  return data
}

/** @param {{ search?: string }} [params] */
export async function getDirectoryComputers(params = {}) {
  const { search = '' } = params
  const qp = {}
  if (search && String(search).trim()) qp.search = String(search).trim()
  const { data } = await api.get('/admin/directory/computers', { params: qp })
  return data
}

/** Refresh LDAP computer inventory from Active Directory. */
export async function postDirectoryComputersSync() {
  const { data } = await api.post('/admin/directory/computers/sync')
  return data
}

/** Upstream DNS resolvers in force on the gateways (read-only, C-04). */
export async function getDnsResolvers() {
  const { data } = await api.get('/admin/network/dns')
  return data
}

/** @param {Record<string, unknown>} payload */
export async function postDnsVerify(payload) {
  const { data } = await api.post('/admin/network/dns/verify', payload)
  return data
}

/** W6F: addresses the internet check uses (Health "Internet / upstream"); superadmin. */
export async function getInternetCheck() {
  const { data } = await api.get('/admin/network/internet-check')
  return data
}

/** @param {{ tcp_targets: string[], dns_name: string }} payload Overrides the environment. */
export async function putInternetCheck(payload) {
  const { data } = await api.put('/admin/network/internet-check', payload)
  return data
}

/** Remove the console value: the environment or the default applies again. */
export async function resetInternetCheck() {
  const { data } = await api.delete('/admin/network/internet-check')
  return data
}

/** @param {{ tcp_targets?: string[], dns_name?: string }} payload One check now; changes nothing. */
export async function testInternetCheck(payload) {
  const { data } = await api.post('/admin/network/internet-check/test', payload)
  return data
}

/** Appliance-mode capability flags for the Network workspace. */
export async function getNetworkCapabilities() {
  const { data } = await api.get('/admin/network/capabilities')
  return data
}

/** Read-only host NIC snapshot (requires SWG_APPLIANCE_MODE=1). */
export async function getHostInterface() {
  const { data } = await api.get('/admin/network/interface')
  return data
}

/** Provisioning state machine snapshot from host-agent. */
export async function getNetworkStatus() {
  const { data } = await api.get('/admin/network/status')
  return data
}

/** Discovered physical NICs from host-agent. */
export async function getNetworkInterfaces() {
  const { data } = await api.get('/admin/network/interfaces')
  return data
}

/** Persist dual-NIC production network intent to host-agent. */
export async function putNetworkDesired(payload) {
  const { data } = await api.put('/admin/network/desired', payload)
  return data
}

/** Current desired dual-NIC document from host-agent. */
export async function getNetworkDesired() {
  const { data } = await api.get('/admin/network/desired')
  return data
}

/** Isolated vs Linked snapshot (interface roles, not hardcoded IPs). */
export async function getNetworkIsolation() {
  const { data } = await api.get('/admin/network/isolation')
  return data
}

/** Start netplan try trial via host-agent. */
export async function postNetworkApply() {
  const { data } = await api.post('/admin/network/apply')
  return data
}

/** Commit netplan trial after operator verification. */
export async function postNetworkConfirm() {
  const { data } = await api.post('/admin/network/confirm')
  return data
}

/** Abort netplan trial and restore last applied configuration. */
export async function postNetworkRollback() {
  const { data } = await api.post('/admin/network/rollback')
  return data
}

/** Client gateway profile for GPO / direct-proxy snippet generation. */
export async function getClientGatewayProfile() {
  const { data } = await api.get('/admin/network/client-gateway')
  return data
}

/** @param {Record<string, unknown>} payload */
export async function putClientGatewayProfile(payload) {
  const { data } = await api.put('/admin/network/client-gateway', payload)
  return data
}

/** Email ingester configuration (journal, watcher, quarantine). */
export async function getEmailConfig() {
  const { data } = await api.get('/admin/email/config')
  return data
}

/** Email ingester runtime status (bypass window during sidecar outages). */
export async function getEmailStatus() {
  const { data } = await api.get('/admin/email/status')
  return data
}

/** @param {Record<string, unknown>} payload */
export async function putEmailConfig(payload) {
  const { data } = await api.put('/admin/email/config', payload)
  return data
}

/** Edge policy snapshot status (Wasm shared volume). */
export async function getEdgePolicyStatus() {
  const { data } = await api.get('/admin/edge-policy/status')
  return data
}

/** Delete one Mongo classify traffic log row (audit-before-delete on server). */
export async function deleteTrafficLog(logId) {
  const { data } = await api.delete(`/admin/traffic-logs/${encodeURIComponent(logId)}`)
  return data
}

/**
 * Edge policy snapshot rebuild (sidecar BFF: POST /admin/edge-policy/rebuild).
 * @param {{ sync?: boolean }} [opts] sync=true waits for compile to finish (recommended for UI).
 */
export async function postEdgePolicyRebuild({ sync = true } = {}) {
  const { data } = await api.post('/admin/edge-policy/rebuild', null, {
    params: sync ? { sync: true } : {},
    timeout: sync ? 90_000 : 30_000,
  })
  return data
}

/** @param {{ status?: string, limit?: number }} params */
export async function getAppeals(params = {}) {
  const { status, limit = 50 } = params
  const qp = { limit }
  if (status) qp.status = status
  const { data } = await api.get('/admin/appeals', { params: qp })
  return data
}

/** @param {string} appealId */
export async function postAppealApprove(appealId) {
  const { data } = await api.post('/admin/appeals/approve', { appeal_id: appealId })
  return data
}

/** @param {string} appealId */
export async function postAppealDeny(appealId) {
  const { data } = await api.post('/admin/appeals/deny', { appeal_id: appealId })
  return data
}

/** Enterprise license status (V2). */
export async function getLicenseStatus() {
  const { data } = await api.get('/admin/license/status')
  return data
}

/** Edition name, user limit and module map (`GET /admin/edition`). */
export async function getEdition() {
  const { data } = await api.get('/admin/edition')
  return data
}

/** W9-6: resolved modules with the "Use my monitoring" console view (GET /admin/effective-config, auditor). */
export async function getEffectiveConfig() {
  const { data } = await api.get('/admin/effective-config')
  return data
}

/** W9-6: the "Use my monitoring" switch (GET /admin/monitoring/own, superadmin, interactive session). */
export async function getOwnMonitoring() {
  const { data } = await api.get('/admin/monitoring/own')
  return data
}

/** W9-6: turn "Use my monitoring" on or off (PUT /admin/monitoring/own, superadmin, interactive session). */
export async function setOwnMonitoring(on) {
  const { data } = await api.put('/admin/monitoring/own', { on: Boolean(on) })
  return data
}

/** @param {string} token SWG-LIC-v2 signed license token */
export async function activateLicense(token) {
  const { data } = await api.put('/admin/license/activate', { token })
  return data
}

/** Clear active deployment license (superadmin). */
export async function deactivateLicense() {
  const { data } = await api.delete('/admin/license/activate')
  return data
}

/** Website category blocklists (V2 premium). */
export async function getCategories() {
  const { data } = await api.get('/admin/categories')
  return data
}

/** @param {string} catId @param {string[]} domains */
export async function addCategoryDomains(catId, domains) {
  const { data } = await api.post(`/admin/categories/${encodeURIComponent(catId)}/domains`, {
    domains,
  })
  return data
}

/** @param {string} catId */
export async function clearCategory(catId) {
  const { data } = await api.delete(`/admin/categories/${encodeURIComponent(catId)}`)
  return data
}

/** Push category domains into edge snapshot (slow path). */
export async function syncCategoriesToEdge() {
  const { data } = await api.post('/admin/categories/sync', null, { timeout: 90_000 })
  return data
}

/** Shadow IT risk ledger for current tenant. */
export async function getShadowItLedger() {
  const { data } = await api.get('/admin/shadow-it/ledger')
  return data
}

/** PR17c: accept-risk audit (operator reason required). */
export async function acceptShadowItRisk({ host, reason, template = 'accept_risk' }) {
  const { data } = await api.post('/admin/shadow-it/accept', { host, reason, template })
  return data
}

/** Single DLP event + case envelope (Wave 1b-cases). */
export async function getDlpEvent(eventId) {
  const { data } = await api.get(`/api/v1/admin/dlp/events/${encodeURIComponent(eventId)}`)
  return data
}

/** E2: upsert SOC case workflow (does not mutate immutable dlp_events). */
export async function patchDlpEventCase(eventId, body = {}) {
  const { data } = await api.patch(
    `/api/v1/admin/dlp/events/${encodeURIComponent(eventId)}/case`,
    body,
  )
  return data
}

/** DLP compliance ledger events (V3). Default view=violations (Wave 1b). */
export async function getDlpEvents(params = {}) {
  const {
    limit = 50,
    hours = 168,
    view = 'violations',
    verdict,
    channel,
    rule,
    scanPath,
    userId,
    deviceId,
    destClass,
    sensitivityClass,
    riskAction,
    afterId,
  } = params
  const qp = { limit: capDlpEventsLimit(limit), hours, view }
  if (verdict) qp.verdict = verdict
  if (channel) qp.channel = channel
  if (rule) qp.rule = rule
  if (scanPath) qp.scan_path = scanPath
  if (userId) qp.user_id = userId
  if (deviceId) qp.device_id = deviceId
  if (destClass) qp.dest_class = destClass
  if (sensitivityClass) qp.sensitivity_class = sensitivityClass
  if (riskAction) qp.risk_action = riskAction
  if (afterId) qp.after_id = afterId
  const { data } = await api.get('/api/v1/admin/dlp/events', { params: qp })
  return data
}

/** DLP compliance KPI summary (V3). */
export async function getDlpStats(hours = 24) {
  const { data } = await api.get('/api/v1/admin/dlp/stats', { params: { hours } })
  return data
}

/** PR20: DLP compliance to-do queue status (FF_DLP_QUEUE). */
export async function getDlpQueueStatus() {
  const { data } = await api.get('/api/v1/admin/dlp/queue/status')
  return data
}

/** PR20: open DLP to-do queue rows (not CRM). */
export async function getDlpQueue(params = {}) {
  const { limit = 50, hours = 168, status } = params
  const qp = { limit, hours }
  if (status) qp.status = status
  const { data } = await api.get('/api/v1/admin/dlp/queue', { params: qp })
  return data
}

/** Active false-positive exceptions for the tenant. */
export async function getDlpExceptions() {
  const { data } = await api.get('/api/v1/admin/dlp/exceptions')
  return data
}

/** Create a false-positive exception for a rule or indicator. */
export async function createDlpException(payload) {
  const { data } = await api.post('/api/v1/admin/dlp/exceptions', payload)
  return data
}

/** @param {string} exceptionId */
export async function deleteDlpException(exceptionId) {
  const { data } = await api.delete(
    `/api/v1/admin/dlp/exceptions/${encodeURIComponent(exceptionId)}`,
  )
  return data
}

export async function getDlpPolicy() {
  const { data } = await api.get('/api/v1/admin/dlp/policy')
  return data
}

export async function putDlpPolicy(payload) {
  const { data } = await api.put('/api/v1/admin/dlp/policy', payload)
  return data
}

export async function getDlpFingerprints() {
  const { data } = await api.get('/api/v1/admin/dlp/fingerprints')
  return data
}

export async function createDlpFingerprint(payload) {
  const { data } = await api.post('/api/v1/admin/dlp/fingerprints', payload)
  return data
}

/** @param {string} fingerprintId */
export async function deleteDlpFingerprint(fingerprintId) {
  const { data } = await api.delete(
    `/api/v1/admin/dlp/fingerprints/${encodeURIComponent(fingerprintId)}`,
  )
  return data
}

export async function classifyDlpPreview(payload) {
  const { data } = await api.post('/api/v1/admin/dlp/classify-preview', payload)
  return data
}

/** Tenant custom DLP regex rules. */
export async function getDlpCustomRules() {
  const { data } = await api.get('/api/v1/admin/dlp/rules')
  return data
}

/** @param {{ name: string, regex_pattern: string, risk_level?: string, description?: string, is_active?: boolean }} payload */
export async function createDlpCustomRule(payload) {
  const { data } = await api.post('/api/v1/admin/dlp/rules', payload)
  return data
}

/** @param {string} ruleId */
export async function deleteDlpCustomRule(ruleId) {
  const { data } = await api.delete(`/api/v1/admin/dlp/rules/${encodeURIComponent(ruleId)}`)
  return data
}

/** RBI on-demand sessions (admin). */
export async function getRbiStatus() {
  const { data } = await api.get('/admin/rbi/status')
  return data
}

/** @param {{ includeDestroyed?: boolean }} [opts] */
export async function getRbiSessions(opts = {}) {
  const { includeDestroyed = false } = opts
  const { data } = await api.get('/admin/rbi/sessions', {
    params: includeDestroyed ? { include_destroyed: true } : undefined,
  })
  return data
}

/**
 * @param {{ url?: string, browser?: string, image_id?: string, duration_minutes?: number }} body
 */
export async function createRbiSession(body) {
  const { data } = await api.post('/admin/rbi/sessions', body)
  return data
}

/** @param {string} rbiSessionId Goblin session id (path segment). */
export async function destroyRbiSession(rbiSessionId) {
  const { data } = await api.delete(`/admin/rbi/sessions/${encodeURIComponent(rbiSessionId)}`)
  return data
}

/** Read-only operator notifications (AM firing + cert gauge + banner). */
export async function getNotifications() {
  const { data } = await api.get('/admin/notifications')
  return data
}

/** Open appealed URL in a short-lived RBI session (policy_editor). @param {string} appealId */
export async function postAppealInspect(appealId) {
  const { data } = await api.post(`/admin/appeals/${encodeURIComponent(appealId)}/inspect`)
  return data
}

/* ——— M1 Security sensors (PR4) ——— */

/** ClamAV honesty status for Admin → Security → Antivirus. */
export async function getScanStatus() {
  const { data } = await api.get('/api/v1/admin/scan/status')
  return data
}

/** Super-admin file scan on/off + fail mode. */
export async function putScanSettings(payload) {
  const { data } = await api.put('/api/v1/admin/scan/settings', payload)
  return data
}

/**
 * Operator test scan — raw application/octet-stream (contract bible).
 * @param {ArrayBuffer|Blob|Uint8Array} body
 * @param {{ filename?: string }} [opts]
 */
export async function postScanFile(body, opts = {}) {
  const headers = { 'Content-Type': 'application/octet-stream' }
  if (opts.filename) headers['X-Amastan-Filename'] = opts.filename
  const { data } = await api.post('/api/v1/admin/scan/file', body, {
    headers,
    timeout: 120_000,
    transformRequest: [
      (payload, h) => {
        // Keep octet-stream; axios otherwise JSON-encodes ArrayBuffer.
        if (h && typeof h === 'object') {
          h['Content-Type'] = 'application/octet-stream'
        }
        return payload
      },
    ],
  })
  return data
}

/** Blocky / DNS block sensor status. */
export async function getDnsBlockStatus() {
  const { data } = await api.get('/api/v1/admin/dns/status')
  return data
}

/** Phish warn sensor status for Protect › Phishing warnings. */
export async function getPhishStatus() {
  const { data } = await api.get('/api/v1/security/phish/status')
  return data
}

/** Operator URL probe against the warn sensor. */
export async function postPhishCheck(payload) {
  const { data } = await api.post('/api/v1/security/phish/check', payload)
  return data
}

/** OPA / readable-rules buyer-gated status. */
export async function getRegoStatus() {
  const { data } = await api.get('/api/v1/policy/rego/status')
  return data
}

/** List Amastan DNS denylist domains. */
export async function getDnsBlocks() {
  const { data } = await api.get('/api/v1/admin/dns/blocks')
  return data
}

/** @param {string} domain */
export async function addDnsBlock(domain) {
  const { data } = await api.post('/api/v1/admin/dns/block', { domain, list: 'amastan' })
  return data
}

/** @param {string} domain */
export async function removeDnsBlock(domain) {
  const { data } = await api.delete('/api/v1/admin/dns/block', {
    params: { domain, list: 'amastan' },
  })
  return data
}

/** Threat intel sync status. */
export async function getIntelStatus() {
  const { data } = await api.get('/api/v1/intel/status')
  return data
}

/** @param {{ airgap?: boolean }} [opts] */
export async function postIntelRefresh(opts = {}) {
  const { data } = await api.post('/api/v1/intel/refresh', null, {
    params: opts.airgap ? { airgap: true } : undefined,
    timeout: 120_000,
  })
  return data
}


/** P6b inbox: open / acknowledged / resolved problems with what to do. */
export async function getNotificationInbox(states = 'open,acknowledged') {
  const { data } = await api.get('/admin/notifications/inbox', { params: { state: states } })
  return data
}

export async function acknowledgeNotification(id) {
  const { data } = await api.post(`/admin/notifications/inbox/${encodeURIComponent(id)}/ack`)
  return data
}

export async function getNotificationPreferences() {
  const { data } = await api.get('/admin/notifications/preferences')
  return data
}

export async function saveNotificationPreferences(prefs) {
  const { data } = await api.put('/admin/notifications/preferences', prefs)
  return data
}

export async function getSharedRecipients() {
  const { data } = await api.get('/admin/notifications/shared')
  return data
}

export async function saveSharedRecipient(recipient) {
  const { data } = await api.put('/admin/notifications/shared', recipient)
  return data
}

export async function deleteSharedRecipient(id) {
  const { data } = await api.delete(`/admin/notifications/shared/${encodeURIComponent(id)}`)
  return data
}

export async function getMailStatus() {
  const { data } = await api.get('/admin/mail/status')
  return data
}

export async function saveMailSettings(settings) {
  const { data } = await api.put('/admin/mail/settings', settings)
  return data
}

export async function sendTestMail(to) {
  const { data } = await api.post('/admin/mail/test', { to }, { timeout: 95000 })
  return data
}

export async function getChatChannels() {
  const { data } = await api.get('/admin/mail/chat')
  return data
}

/**
 * W9-5: add one channel from its form ({type: "webhook", url}); the server builds and checks the link.
 * A new channel has names off (no include_names in the body, design §3.3).
 */
export async function addChatChannel(form) {
  if (!form || typeof form !== 'object' || Array.isArray(form)) {
    throw new TypeError('addChatChannel takes the channel form object ({type, url})')
  }
  const { data } = await api.post('/admin/mail/chat', form)
  return data
}

export async function removeChatChannel(index) {
  const { data } = await api.delete(`/admin/mail/chat/${Number(index)}`)
  return data
}

/** W9-5 §4: the test message to that channel only. */
export async function testChatChannel(index) {
  const { data } = await api.post(`/admin/mail/chat/${Number(index)}/test`, {}, { timeout: 45000 })
  return data
}

/** W9-5 §3.3: names of people on or off for one channel (superadmin, audited). */
export async function setChatChannelNames(index, includeNames) {
  const { data } = await api.put(`/admin/mail/chat/${Number(index)}/privacy`, { include_names: includeNames === true })
  return data
}

/** W9-5 §3.5: the exact posts a channel of this type would receive (no secret, nothing saved). */
export async function previewChatChannel(type, includeNames = false) {
  const { data } = await api.post('/admin/mail/chat/preview', { type, include_names: includeNames === true })
  return data
}

/**
 * W9-5b §1, §2: a new link and/or a new name for the channel at `index` (super admin). `id` is the
 * row the console showed: the server answers 409 when the row at that index is another one, 404 when
 * there is none. A body with `id` and `name` only is a rename (the link is not sent or checked).
 */
export async function changeChatChannel(index, body) {
  if (!body || typeof body.id !== 'string' || !body.id) {
    throw new TypeError('changeChatChannel takes the row id ({id, name} or {id, type, url, name?})')
  }
  const { data } = await api.put(`/admin/mail/chat/${Number(index)}`, body)
  return data
}

/** W9-5b §3: one PagerDuty test page with the saved key (super admin; no body; the server waits 60 s). */
export async function testPagerDuty() {
  const { data } = await api.post('/admin/mail/pagerduty/test', {}, { timeout: 75000 })
  return data
}

/** W9-5 §6.3: PagerDuty through the alert service (state only, never the key). */
export async function getPagerDuty() {
  const { data } = await api.get('/admin/mail/pagerduty')
  return data
}

/** W9-5 §6.3: save the routing key (write-only) and the region, us or eu (superadmin). */
export async function savePagerDuty(routingKey, region) {
  const { data } = await api.put('/admin/mail/pagerduty', { routing_key: routingKey, region })
  return data
}

export async function removePagerDuty() {
  const { data } = await api.delete('/admin/mail/pagerduty')
  return data
}

export async function getMailDeliveries(limit = 50) {
  const { data } = await api.get('/admin/mail/deliveries', { params: { limit } })
  return data
}

export async function getAdminUiScheme() {
  const { data } = await api.get('/admin/preferences/admin-ui')
  return data
}

/** @param {{ scheme?: 'http'|'https', hatch_hours?: number, confirm?: boolean }} body */
export async function putAdminUiScheme(body) {
  const { data } = await api.put('/admin/preferences/admin-ui', body, { timeout: 120_000 })
  return data
}

/** R1: set the Admin UI name ('' = management IP). The stack restarts after the reply. */
/** R1: open vendor support access with a signed bundle (.json text + .sig text). Superadmin. */
export async function postSupportBundle(bundle, signature) {
  const { data } = await api.post('/admin/preferences/ssh/bundle', { bundle, signature }, { timeout: 60_000 })
  return data
}

export async function putAdminUiName(name) {
  const { data } = await api.put('/admin/preferences/admin-ui/name', { name }, { timeout: 30_000 })
  return data
}
