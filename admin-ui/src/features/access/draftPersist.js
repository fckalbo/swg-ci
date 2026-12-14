/**
 * Browser-local unsaved Access draft persistence.
 * No Mongo / no new server collections — Identity & SoTs stay untouched.
 *
 * Falls back to an in-memory Map when localStorage is unavailable (SSR / tests).
 */

const PREFIX = 'amastan.access.draft.v1'
const memory = new Map()

function storageKey(half, groupKey) {
  return `${PREFIX}:${half || 'all'}:${groupKey || '_'}`
}

function readRaw(key) {
  if (typeof localStorage !== 'undefined') {
    try {
      return localStorage.getItem(key)
    } catch {
      /* private mode */
    }
  }
  return memory.has(key) ? memory.get(key) : null
}

function writeRaw(key, value) {
  if (typeof localStorage !== 'undefined') {
    try {
      if (value == null) localStorage.removeItem(key)
      else localStorage.setItem(key, value)
      return
    } catch {
      /* fall through to memory */
    }
  }
  if (value == null) memory.delete(key)
  else memory.set(key, value)
}

/** @returns {Record<string, string>|null} pairKey → effect */
export function loadDraftEffects(half, groupKey) {
  try {
    const raw = readRaw(storageKey(half, groupKey))
    if (!raw) return null
    const parsed = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object' || !parsed.effects) return null
    return parsed.effects
  } catch {
    return null
  }
}

/** @param {Map<string, string>|Record<string, string>} effects */
export function saveDraftEffects(half, groupKey, effects) {
  const obj =
    effects instanceof Map ? Object.fromEntries(effects.entries()) : { ...(effects || {}) }
  if (!Object.keys(obj).length) {
    writeRaw(storageKey(half, groupKey), null)
    return
  }
  writeRaw(
    storageKey(half, groupKey),
    JSON.stringify({ savedAt: new Date().toISOString(), effects: obj }),
  )
}

export function clearDraftEffects(half, groupKey) {
  writeRaw(storageKey(half, groupKey), null)
}

/** Matrix-wide draft (all groups × systems). */
export function loadMatrixDraft() {
  return loadDraftEffects('matrix', 'all')
}

export function saveMatrixDraft(effects) {
  saveDraftEffects('matrix', 'all', effects)
}

export function clearMatrixDraft() {
  clearDraftEffects('matrix', 'all')
}
