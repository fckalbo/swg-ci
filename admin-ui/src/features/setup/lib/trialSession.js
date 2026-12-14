const KEY = 'swg-setup-wizard-trial-pending'

export function markWizardTrialPending() {
  try {
    sessionStorage.setItem(KEY, '1')
  } catch {
    /* ignore */
  }
}

export function clearWizardTrialPending() {
  try {
    sessionStorage.removeItem(KEY)
  } catch {
    /* ignore */
  }
}

export function isWizardTrialPending() {
  try {
    return sessionStorage.getItem(KEY) === '1'
  } catch {
    return false
  }
}
