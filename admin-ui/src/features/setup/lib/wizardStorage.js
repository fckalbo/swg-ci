const STORAGE_KEY = 'swg-setup-wizard-v1'
/**
 * @typedef {{
 *   stepId: string,
 *   summaries?: Record<string, string>,
 *   skippedPeople?: boolean,
 *   enrolledDeviceId?: string,
 *   verifySeen?: boolean,
 * }} WizardSnapshot
 */

/** @returns {WizardSnapshot | null} */
export function loadWizardProgress() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object') return null
    return /** @type {WizardSnapshot} */ (parsed)
  } catch {
    return null
  }
}

/** @param {WizardSnapshot} snapshot */
export function saveWizardProgress(snapshot) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(snapshot))
  } catch {
    /* quota / private mode */
  }
}

export function clearWizardProgress() {
  try {
    localStorage.removeItem(STORAGE_KEY)
  } catch {
    /* ignore */
  }
}
