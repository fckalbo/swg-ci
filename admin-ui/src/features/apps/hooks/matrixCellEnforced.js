/**
 * Pure cell enforcement for Who-can-reach-what matrix.
 * private_app / inside → Pomerium half; otherwise CASB/outside half.
 */
export function cellEnforcedForSystem(system, { casbEnforced, pomeriumEnforced }) {
  if (system?.kind === 'private_app' || system?.half === 'inside') return pomeriumEnforced
  return casbEnforced
}
