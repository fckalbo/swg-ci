/**
 * Edition → visible pages (founder decision D3: hide, no lock icons).
 * Module ids match config/modules/registry.yaml.
 */

/** Pseudo-module for engineer pages that no free edition ships (optional packs, sites, honesty gates). */
export const INTERNAL_MODULE = 'internal'

const FREE_EDITIONS = new Set(['lite', 'community'])

/**
 * Plain names, in display order. Labels live in common.json under `edition.module.*`.
 */
export const MODULE_ORDER = [
  'core',
  'rbi',
  'ai-edge',
  'ai-heavy',
  'filescan',
  'dlp',
  'casb',
  'mail',
  'onestory',
  'dns',
  'ztna',
  'soar',
  'genai_report',
  'obs_full',
  'ai_guard',
]

/** What Community adds over Lite, shown on About this edition for Lite. */
export const COMMUNITY_ADDS = ['ai-edge', 'dlp', 'filescan', 'casb', 'mail', 'onestory']

/**
 * Build the module check from a GET /admin/edition answer.
 * No answer (pending, failed, or no permission) → every page shows; the server still refuses.
 * @param {{ edition?: string, modules?: Record<string, boolean> } | null | undefined} data
 * @returns {(moduleId: string) => boolean}
 */
export function editionModuleCheck(data) {
  if (!data || typeof data !== 'object' || !data.modules || typeof data.modules !== 'object') {
    return () => true
  }
  const modules = data.modules
  const free = FREE_EDITIONS.has(String(data.edition || ''))
  return (moduleId) => {
    if (!moduleId || moduleId === 'core') return true
    if (moduleId === INTERNAL_MODULE) return !free
    if (!(moduleId in modules)) return true
    return modules[moduleId] === true
  }
}

/**
 * Three-way module state, so a module the edition can have but that is off ("off": show how to
 * turn it on) differs from one the edition does not have ("absent": Not included).
 * `off` only for a module listed in `modules_available` as available and not on. Every other
 * module keeps today's rule: off means absent. No answer → every module is "on" (fail open).
 * @param {{ edition?: string, modules?: Record<string, boolean>, modules_available?: Record<string, boolean> } | null | undefined} data
 * @returns {(moduleId: string) => 'on' | 'off' | 'absent'}
 */
export function editionModuleState(data) {
  const check = editionModuleCheck(data)
  const available =
    data && typeof data === 'object' && data.modules_available && typeof data.modules_available === 'object'
      ? data.modules_available
      : {}
  return (moduleId) => {
    if (moduleId && available[moduleId] === true && data?.modules && typeof data.modules === 'object') {
      return data.modules[moduleId] === true ? 'on' : 'off'
    }
    if (moduleId && available[moduleId] === false && data?.modules && typeof data.modules === 'object') {
      return 'absent'
    }
    return check(moduleId) ? 'on' : 'absent'
  }
}

/**
 * D4: does DLP keep a copy of leaked content? Only an explicit `dlp_evidence: false` from
 * GET /admin/edition says no (R1 Community has no evidence store: detect and alert only).
 * @param {{ dlp_evidence?: boolean } | null | undefined} data
 */
export function dlpKeepsEvidence(data) {
  return !(data && data.dlp_evidence === false)
}

/**
 * @param {Record<string, boolean> | undefined} modules
 * @returns {string[]}
 */
export function modulesOn(modules) {
  if (!modules || typeof modules !== 'object') return []
  const known = MODULE_ORDER.filter((id) => modules[id] === true)
  const extra = Object.keys(modules)
    .filter((id) => modules[id] === true && !MODULE_ORDER.includes(id))
    .sort()
  return [...known, ...extra]
}
