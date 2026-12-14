import { api } from './api.js'

/** @returns {Promise<unknown>} Script registry metadata from the sidecar. */
export async function getScriptsRegistry() {
  const { data } = await api.get('/admin/scripts/registry')
  return data
}

/**
 * Execute a registered admin script.
 * @param {string} scriptName
 * @param {string[]} [args]
 */
export async function runScript(scriptName, args = []) {
  const { data } = await api.post(`/admin/scripts/${encodeURIComponent(scriptName)}`, { args })
  return data
}

/** @param {number} [limit] */
export async function getScriptExecutions(limit = 50) {
  const { data } = await api.get('/admin/scripts/executions', { params: { limit } })
  return data
}

/** Verify the current JWT is accepted for admin routes. */
export async function authCheck() {
  const { data } = await api.get('/admin/auth-check')
  return data
}
