/**
 * Inside / Outside catalog adapters. No grant logic.
 */

import {
  createCasbAppRule,
  createZtnaApp,
  deleteCasbAppRule,
  deleteZtnaApp,
  seedDemoApp,
} from './accessApi.js'
import { catalogSystems } from './accessRefs.js'

/** @param {object} systemsPayload from GET /access/systems */
export function insideAdapter(systemsPayload) {
  const { inside } = catalogSystems(systemsPayload || {})
  return {
    half: 'inside',
    systems: inside,
    capabilities: { create: true, delete: true, seedDemo: true },
    createMode: 'ztna',
    casbAdminPath: null,
    async createSystem(body) {
      return createZtnaApp(body)
    },
    async deleteSystem(appId) {
      return deleteZtnaApp(appId)
    },
    async seedDemo() {
      return seedDemoApp()
    },
  }
}

/** Outside: CASB-lite host rules via /policy/casb/app-rule. */
export function outsideAdapter(systemsPayload) {
  const { outside } = catalogSystems(systemsPayload || {})
  return {
    half: 'outside',
    systems: outside,
    capabilities: { create: true, delete: true, seedDemo: false },
    createMode: 'casb',
    casbAdminPath: '/apps/cloud-rules',
    async createSystem(body) {
      const host = String(body.host || body.name || '')
        .trim()
        .toLowerCase()
        .replace(/\.$/, '')
      const action = String(body.action || 'monitor').trim().toLowerCase() || 'monitor'
      return createCasbAppRule({
        host,
        action,
        path_prefix: body.path_prefix || '',
        rule_id: body.rule_id || undefined,
      })
    },
    async deleteSystem(ruleId) {
      return deleteCasbAppRule(ruleId)
    },
  }
}
