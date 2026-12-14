/** Canonical rail steps (S01 welcome is outside the five). */
export const SETUP_RAIL_STEPS = ['license', 'network', 'people', 'firstPc', 'verify']

/** @typedef {'welcome' | 'license' | 'licenseOther' | 'network' | 'networkTrial' | 'people' | 'firstPc' | 'verify' | 'done'} SetupScreenId */

/**
 * @param {{ hostManageable?: boolean, needsLicence?: boolean, hasWindowsBundle?: boolean, skippedPeople?: boolean }} ctx
 */
function afterWelcome(ctx) {
  if (ctx.needsLicence !== false) return 'license'
  if (ctx.hostManageable !== false) return 'network'
  return 'people'
}

/**
 * @param {{ hostManageable?: boolean, needsLicence?: boolean, hasWindowsBundle?: boolean, skippedPeople?: boolean }} ctx
 */
function afterPeople(ctx) {
  if (ctx.hasWindowsBundle === false) return 'verify'
  return 'firstPc'
}

/**
 * @param {SetupScreenId} screen
 * @param {{ hostManageable?: boolean, needsLicence?: boolean, hasWindowsBundle?: boolean, skippedPeople?: boolean }} ctx
 */
export function nextScreen(screen, ctx = {}) {
  const hostManageable = ctx.hostManageable !== false
  switch (screen) {
    case 'welcome':
      return afterWelcome(ctx)
    case 'license':
    case 'licenseOther':
      return hostManageable ? 'network' : 'people'
    case 'network':
      return 'people'
    case 'networkTrial':
      return 'people'
    case 'people':
      return afterPeople(ctx)
    case 'firstPc':
      return 'verify'
    case 'verify':
      return 'done'
    default:
      return screen
  }
}

/**
 * @param {SetupScreenId} screen
 * @param {{ hostManageable?: boolean, needsLicence?: boolean, hasWindowsBundle?: boolean }} ctx
 */
export function previousScreen(screen, ctx = {}) {
  const hostManageable = ctx.hostManageable !== false
  const needsLicence = ctx.needsLicence !== false
  switch (screen) {
    case 'license':
    case 'licenseOther':
      return 'welcome'
    case 'network':
      return needsLicence ? 'license' : 'welcome'
    case 'networkTrial':
      return 'network'
    case 'people':
      if (hostManageable) return 'network'
      return needsLicence ? 'license' : 'welcome'
    case 'firstPc':
      return 'people'
    case 'verify':
      return ctx.hasWindowsBundle === false ? 'people' : 'firstPc'
    case 'done':
      return 'verify'
    default:
      return 'welcome'
  }
}

/**
 * @param {SetupScreenId} screen
 */
export function railStepForScreen(screen) {
  if (screen === 'license' || screen === 'licenseOther') return 'license'
  if (screen === 'network' || screen === 'networkTrial') return 'network'
  if (screen === 'people') return 'people'
  if (screen === 'firstPc') return 'firstPc'
  if (screen === 'verify' || screen === 'done') return 'verify'
  return null
}

/**
 * Rail steps that apply to this pack (P-r).
 * @param {{ needsLicence?: boolean, hasWindowsBundle?: boolean }} ctx
 */
export function setupRailStepsForPack(ctx = {}) {
  return SETUP_RAIL_STEPS.filter((step) => {
    if (step === 'license' && ctx.needsLicence === false) return false
    if (step === 'firstPc' && ctx.hasWindowsBundle === false) return false
    return true
  })
}
