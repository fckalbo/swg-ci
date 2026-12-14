/**
 * @param {{ hydrated: boolean, isAdmin: boolean, isSuperadmin: boolean }} auth
 * @returns {'loading' | 'denied' | 'notAllowed' | 'list'}
 */
export function adminsSurface({ hydrated, isAdmin, isSuperadmin }) {
  if (!hydrated) return 'loading'
  if (!isAdmin) return 'denied'
  if (!isSuperadmin) return 'notAllowed'
  return 'list'
}
