import { useQuery } from '@tanstack/react-query'
import { api } from '@/shared/lib/api.js'

/** Read hooks over the sidecar AI guard admin API (sidecar/app/ai_pack/admin_routes.py). */
const BASE = '/api/v1/ai-guard'

/**
 * @param {string} path
 * @param {Record<string, unknown>} [params]
 */
async function get(path, params) {
  return (await api.get(`${BASE}${path}`, params ? { params } : undefined)).data
}

export const aiGuardKeys = {
  tools: ['ai-guard', 'tools'],
  rules: ['ai-guard', 'rules'],
  chainVerify: ['ai-guard', 'chain', 'verify'],
  checkpoints: ['ai-guard', 'chain', 'checkpoints'],
  drillRuns: (limit) => ['ai-guard', 'drill', 'runs', limit],
  drillRun: (id) => ['ai-guard', 'drill', 'runs', 'one', id],
}

export const getAiTools = () => get('/tools')

/** Every write carries the revision it was based on; a stale one answers 409 stale_revision. */
export async function patchAiTool(appId, body) {
  return (await api.patch(`${BASE}/tools/${encodeURIComponent(appId)}`, body)).data
}
export async function putAiToolActions(appId, body) {
  return (await api.put(`${BASE}/tools/${encodeURIComponent(appId)}/actions`, body)).data
}
export const getAiRules = () => get('/rules')

/** Rules writes: every one carries the revision it was based on (409 stale_revision otherwise). */
export async function putRuleActions(body) {
  return (await api.put(`${BASE}/rules/actions`, body)).data
}
export async function createKeywordRule(body) {
  return (await api.post(`${BASE}/rules/keywords`, body)).data
}
export async function patchKeywordRule(id, body) {
  return (await api.patch(`${BASE}/rules/keywords/${encodeURIComponent(id)}`, body)).data
}
export async function deleteKeywordRule(id, revision) {
  return (await api.delete(`${BASE}/rules/keywords/${encodeURIComponent(id)}`, { params: { revision } })).data
}
export async function createException(body) {
  return (await api.post(`${BASE}/rules/exceptions`, body)).data
}
export async function deleteException(id, revision) {
  return (await api.delete(`${BASE}/rules/exceptions/${encodeURIComponent(id)}`, { params: { revision } })).data
}
export const getChainVerify = () => get('/chain/verify')
export const getChainCheckpoints = (limit = 60) => get('/chain/checkpoints', { limit })
export const getDrillRuns = (limit = 20) => get('/drill/runs', { limit })
export const getDrillRun = (id) => get(`/drill/runs/${encodeURIComponent(id)}`)
export const postDrill = async () => (await api.post(`${BASE}/drill`)).data
/** Resolves to the sealed checkpoint, or null when there is nothing new to seal. */
export const postChainCheckpoint = async () => (await api.post(`${BASE}/chain/checkpoint`)).data
export const getHonestyStatus = async () => (await api.get('/api/v1/honesty/status')).data
/** The key id (fingerprint) the box signs with: the X-Key-Id header of its public key. */
export async function getBoxKeyId() {
  const res = await api.get(`${BASE}/proof/public-key.pem`, { responseType: 'text' })
  return res.headers?.['x-key-id'] ?? null
}
export const getKeywordPreview = (ruleId) => get(`/rules/keywords/${encodeURIComponent(ruleId)}/preview`)

/** @param {Record<string, unknown>} [opts] react-query options */
export const useAiTools = (opts = {}) => useQuery({ queryKey: aiGuardKeys.tools, queryFn: getAiTools, ...opts })
/** Preview counts live under the rules key, so every rules write refreshes them too. */
export const useKeywordPreview = (ruleId, opts = {}) =>
  useQuery({ queryKey: [...aiGuardKeys.rules, 'preview', ruleId], queryFn: () => getKeywordPreview(ruleId), ...opts })
export const useAiRules = (opts = {}) => useQuery({ queryKey: aiGuardKeys.rules, queryFn: getAiRules, ...opts })
export const useChainVerify = (opts = {}) =>
  useQuery({ queryKey: aiGuardKeys.chainVerify, queryFn: getChainVerify, ...opts })
export const useChainCheckpoints = (limit = 60, opts = {}) =>
  useQuery({ queryKey: aiGuardKeys.checkpoints, queryFn: () => getChainCheckpoints(limit), ...opts })
export const useDrillRuns = (limit = 20, opts = {}) =>
  useQuery({ queryKey: aiGuardKeys.drillRuns(limit), queryFn: () => getDrillRuns(limit), ...opts })
export const useDrillRun = (id, opts = {}) =>
  useQuery({ queryKey: aiGuardKeys.drillRun(id), queryFn: () => getDrillRun(id), enabled: Boolean(id), ...opts })
