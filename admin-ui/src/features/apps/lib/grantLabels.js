/**
 * Map grant effect + enforcement to plain words (for tests and UI).
 * Verdict chip tones apply only when outside half is enforced (fn_10).
 * @param {'allow'|'block'|'none'} effect
 * @param {boolean} enforced
 */
export function grantEffectKey(effect, enforced) {
  if (effect === 'block') return enforced ? 'block' : 'blockRecorded'
  if (effect === 'allow') return enforced ? 'allow' : 'allowRecorded'
  return 'none'
}

/**
 * @param {'allow'|'block'|'none'} effect
 * @param {boolean} enforced
 * @returns {'allow'|'block'|'neutral'}
 */
export function grantChipTone(effect, enforced) {
  if (effect === 'none') return 'neutral'
  if (!enforced) return 'neutral'
  return effect === 'block' ? 'block' : 'allow'
}
